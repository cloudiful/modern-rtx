//! The join between a port-8000 offline record and an 8015 index entry.
//!
//! `REPORT-8015-offmsg-identity.md` §4/§8 establish the only join key that
//! exists on both channels: `(MsgID, CreateTime)`. `MsgID` alone is an offline
//! **session** id — every message of one thread carries it — so a lookup by
//! `MsgID` alone resolves several queued messages to the same body. This module
//! therefore:
//!
//! * keeps every index record (repeated `MsgID`s are threads, not duplicates);
//! * compares `MsgID` case-insensitively, because the server wrote one observed
//!   id in lower case;
//! * requires `CreateTime` to agree whenever both sides carry it;
//! * uses `Title`, then the sender and the receiver list only to *narrow* a
//!   still-ambiguous set, never as the sole basis of a match;
//! * **refuses** the record when more than one entry survives: an ambiguous
//!   match is skipped rather than guessed.
//!
//! Every matched entry is consumed, so two port-8000 records can never claim
//! the same body.
//!
//! # What is not proven
//!
//! No capture pairs one message across both channels
//! (`REPORT-8015-offmsg-identity.md` §9.1), so the join itself is inference
//! from the client's design. This module therefore only reports a match when
//! the fields that both channels carry make it unique; a weaker match is
//! indistinguishable from a wrong one and is refused.

use crate::offline_index::OfflineIndexEntry;
use crate::offline_record::OfflineRecord;

/// The fields of one port-8000 record that take part in the join.
///
/// They are borrowed so a parsed [`OfflineRecord`] and the gateway's own
/// expectation type can both be matched without copying the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineMatchKey<'a> {
    /// The record's `MsgID` (the offline session id).
    pub msg_id: &'a str,
    /// The record's trailing `CreateTime`, when it carried one.
    pub create_time: Option<u32>,
    /// The record's title: the message text or an image/file placeholder.
    pub title: &'a str,
    /// The receiver token that is not the owning account.
    pub sender: &'a str,
    /// The whole receiver list, including the owning account.
    pub receivers: &'a str,
}

impl<'a> OfflineMatchKey<'a> {
    /// Borrows the join fields of one parsed record.
    pub fn from_record(record: &'a OfflineRecord) -> Self {
        Self {
            msg_id: &record.msg_id,
            create_time: record.create_time,
            title: &record.title,
            sender: &record.sender,
            receivers: &record.receivers,
        }
    }
}

/// The outcome of matching one port-8000 record against the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineMatch<'a> {
    /// Exactly one index entry matched, and it is now consumed.
    Unique(&'a OfflineIndexEntry),
    /// More than one entry matched and no field separated them.
    ///
    /// The caller must skip the record: any choice would be a guess.
    Ambiguous,
    /// No entry carried the record's message id, or `CreateTime` disagreed.
    NotFound,
}

impl<'a> OfflineMatch<'a> {
    /// The matched entry, if the match was unique.
    pub fn entry(self) -> Option<&'a OfflineIndexEntry> {
        match self {
            Self::Unique(entry) => Some(entry),
            _ => None,
        }
    }

    /// Whether the record could not be matched without guessing.
    pub fn is_ambiguous(self) -> bool {
        matches!(self, Self::Ambiguous)
    }
}

/// Matches port-8000 records against the entries of one 8015 index.
#[derive(Debug)]
pub struct OfflineIndexMatcher<'a> {
    entries: &'a [OfflineIndexEntry],
    consumed: Vec<bool>,
}

impl<'a> OfflineIndexMatcher<'a> {
    /// Starts a matcher over one parsed index document.
    pub fn new(entries: &'a [OfflineIndexEntry]) -> Self {
        Self {
            entries,
            consumed: vec![false; entries.len()],
        }
    }

    /// How many entries have been claimed by a record.
    pub fn claimed(&self) -> usize {
        self.consumed.iter().filter(|taken| **taken).count()
    }

    /// Matches one record, consuming the entry it selects.
    ///
    /// Only an unambiguous result is returned: `MsgID` must be equal ignoring
    /// ASCII case, `CreateTime` must agree when both sides carry it, and any
    /// remaining candidates must be reduced to one by the title, the sender or
    /// the receiver list. Otherwise the answer is [`OfflineMatch::Ambiguous`]
    /// and the caller must skip the record.
    pub fn match_record(&mut self, key: &OfflineMatchKey<'_>) -> OfflineMatch<'a> {
        let mut candidates: Vec<usize> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if self.consumed[index] {
                continue;
            }
            if entry.msg_id.eq_ignore_ascii_case(key.msg_id) {
                candidates.push(index);
            }
        }
        if candidates.is_empty() {
            return OfflineMatch::NotFound;
        }
        if candidates.len() == 1 {
            // A lone candidate is still only a match if its own fields do not
            // contradict the record. After an earlier record consumed one of
            // two same-thread entries, this is exactly the remaining-entry case,
            // and claiming it on the id alone would attach a body to the wrong
            // message.
            let index = candidates[0];
            if self.contradicts(index, key.create_time) {
                return OfflineMatch::NotFound;
            }
            return self.claim(index);
        }

        // `CreateTime` is a per-message field present on both channels. When
        // the record and at least one candidate carry it, it is authoritative:
        // a candidate whose time differs is a different message, so an empty
        // result means no match rather than "the field did not help".
        if let Some(create_time) = key.create_time {
            let with_time: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|index| self.entries[*index].create_time.is_some())
                .collect();
            if !with_time.is_empty() {
                let matching: Vec<usize> = with_time
                    .into_iter()
                    .filter(|index| {
                        self.entries[*index].create_time == Some(u64::from(create_time))
                    })
                    .collect();
                if matching.is_empty() {
                    return OfflineMatch::NotFound;
                }
                candidates = matching;
                if candidates.len() == 1 {
                    return self.claim(candidates[0]);
                }
            }
        }

        // The remaining fields only narrow: a title that matches nothing on the
        // index side may be a rendering difference, so an empty result keeps
        // the previous candidate set instead of rejecting the record.
        candidates = narrow(&candidates, |index| {
            self.entries[index].title.as_deref() == Some(key.title)
        });
        if candidates.len() == 1 {
            return self.claim(candidates[0]);
        }
        candidates = narrow(&candidates, |index| {
            self.entries[index].sender.as_deref() == Some(key.sender)
        });
        if candidates.len() == 1 {
            return self.claim(candidates[0]);
        }
        candidates = narrow(&candidates, |index| {
            self.entries[index].receivers.as_deref() == Some(key.receivers)
        });
        if candidates.len() == 1 {
            return self.claim(candidates[0]);
        }
        OfflineMatch::Ambiguous
    }

    /// Whether the entry's own `CreateTime` refutes the record's.
    ///
    /// A missing value on either side cannot refute anything; a present value
    /// that differs names a different message.
    fn contradicts(&self, index: usize, create_time: Option<u32>) -> bool {
        match (create_time, self.entries[index].create_time) {
            (Some(record), Some(entry)) => entry != u64::from(record),
            _ => false,
        }
    }

    fn claim(&mut self, index: usize) -> OfflineMatch<'a> {
        self.consumed[index] = true;
        OfflineMatch::Unique(&self.entries[index])
    }
}

/// Keeps the candidates the predicate accepts, or all of them when it accepts
/// none (a field that matches nothing carries no information).
fn narrow(candidates: &[usize], predicate: impl Fn(usize) -> bool) -> Vec<usize> {
    let kept: Vec<usize> = candidates
        .iter()
        .copied()
        .filter(|index| predicate(*index))
        .collect();
    if kept.is_empty() {
        candidates.to_vec()
    } else {
        kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        msg_id: &str,
        create_time: u64,
        title: &str,
        addr: u64,
        len: u64,
    ) -> OfflineIndexEntry {
        OfflineIndexEntry {
            msg_id: msg_id.to_string(),
            addr,
            len,
            create_time: Some(create_time),
            title: Some(title.to_string()),
            sender: Some("peer".to_string()),
            receivers: Some("peer;owner".to_string()),
            record_type: None,
        }
    }

    fn key<'a>(msg_id: &'a str, create_time: Option<u32>, title: &'a str) -> OfflineMatchKey<'a> {
        OfflineMatchKey {
            msg_id,
            create_time,
            title,
            sender: "peer",
            receivers: "peer;owner",
        }
    }

    #[test]
    fn a_unique_message_id_matches_its_only_entry() {
        let entries = vec![entry("{A}", 10, "one", 0, 5), entry("{B}", 20, "two", 5, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        let matched = matcher.match_record(&key("{A}", Some(10), "one"));
        assert_eq!(matched.entry().map(|entry| entry.addr), Some(0));
    }

    #[test]
    fn a_repeated_id_is_joined_by_the_create_time() {
        let entries = vec![entry("{A}", 10, "one", 0, 5), entry("{A}", 20, "two", 5, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher
                .match_record(&key("{A}", Some(20), "two"))
                .entry()
                .map(|entry| entry.addr),
            Some(5)
        );
        assert_eq!(matcher.claimed(), 1);
    }

    #[test]
    fn a_create_time_that_matches_nothing_is_not_a_match() {
        let entries = vec![entry("{A}", 10, "one", 0, 5), entry("{A}", 20, "two", 5, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher.match_record(&key("{A}", Some(99), "one")),
            OfflineMatch::NotFound
        );
        assert_eq!(matcher.claimed(), 0);
    }

    #[test]
    fn a_lone_remaining_entry_with_a_different_time_is_not_a_match() {
        // The first record claims the t=10 entry. The second record shares the
        // thread id but carries t=99, so the only remaining candidate (t=20)
        // is a different message and must not be claimed.
        let entries = vec![entry("{A}", 10, "one", 0, 5), entry("{A}", 20, "two", 5, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher
                .match_record(&key("{A}", Some(10), "one"))
                .entry()
                .map(|entry| entry.addr),
            Some(0)
        );
        assert_eq!(
            matcher.match_record(&key("{A}", Some(99), "one")),
            OfflineMatch::NotFound,
            "a lone candidate whose CreateTime differs is a different message"
        );
        assert_eq!(matcher.claimed(), 1, "the refused record claims nothing");
    }

    #[test]
    fn a_lone_candidate_without_a_time_is_still_a_match() {
        // Neither side carries a timestamp, so nothing contradicts the id.
        let mut entries = vec![entry("{A}", 10, "one", 0, 5)];
        entries[0].create_time = None;
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher
                .match_record(&key("{A}", Some(10), "one"))
                .entry()
                .map(|entry| entry.addr),
            Some(0)
        );
    }

    #[test]
    fn a_repeated_id_without_a_create_time_is_narrowed_by_the_title() {
        let entries = vec![entry("{A}", 10, "one", 0, 5), entry("{A}", 20, "two", 5, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher
                .match_record(&key("{A}", None, "two"))
                .entry()
                .map(|entry| entry.addr),
            Some(5)
        );
    }

    #[test]
    fn an_ambiguous_repeated_id_is_refused() {
        let entries = vec![
            entry("{A}", 10, "same", 0, 5),
            entry("{A}", 10, "same", 5, 5),
        ];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        let matched = matcher.match_record(&key("{A}", Some(10), "same"));
        assert!(matched.is_ambiguous());
        assert_eq!(matched.entry(), None);
        assert_eq!(matcher.claimed(), 0, "an ambiguous record claims nothing");
    }

    #[test]
    fn an_identical_title_does_not_hide_a_create_time_difference() {
        let entries = vec![
            entry("{A}", 10, "same", 0, 5),
            entry("{A}", 20, "same", 5, 5),
        ];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher
                .match_record(&key("{A}", Some(20), "same"))
                .entry()
                .map(|entry| entry.addr),
            Some(5)
        );
    }

    #[test]
    fn the_message_id_is_matched_case_insensitively() {
        let entries = vec![entry(
            "{c12e9bf0-3924-41fa-8614-e5063f4d91ce}",
            10,
            "one",
            0,
            5,
        )];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        let matched = matcher.match_record(&key(
            "{C12E9BF0-3924-41FA-8614-E5063F4D91CE}",
            Some(10),
            "one",
        ));
        assert_eq!(matched.entry().map(|entry| entry.addr), Some(0));
    }

    #[test]
    fn a_consumed_entry_is_not_offered_again() {
        let entries = vec![entry("{A}", 10, "one", 0, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert!(
            matcher
                .match_record(&key("{A}", Some(10), "one"))
                .entry()
                .is_some()
        );
        assert_eq!(
            matcher.match_record(&key("{A}", Some(10), "one")),
            OfflineMatch::NotFound
        );
    }

    #[test]
    fn an_unknown_id_matches_nothing() {
        let entries = vec![entry("{A}", 10, "one", 0, 5)];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        assert_eq!(
            matcher.match_record(&key("{Z}", Some(10), "one")),
            OfflineMatch::NotFound
        );
    }

    #[test]
    fn the_sender_narrows_two_entries_of_one_second() {
        let mut first = entry("{A}", 10, "same", 0, 5);
        first.sender = Some("peer1".to_string());
        let mut second = entry("{A}", 10, "same", 5, 5);
        second.sender = Some("peer2".to_string());
        let entries = vec![first, second];
        let mut matcher = OfflineIndexMatcher::new(&entries);
        let mut record = key("{A}", Some(10), "same");
        record.sender = "peer2";
        assert_eq!(
            matcher
                .match_record(&record)
                .entry()
                .map(|entry| entry.addr),
            Some(5)
        );
    }
}
