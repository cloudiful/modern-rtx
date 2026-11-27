// Compares a committed generated artifact with a freshly produced one.
//
// A Windows checkout with `core.autocrlf=true` holds CRLF while generators emit
// LF. Only that line-ending difference is ignored; every other byte, including
// trailing newlines and whitespace, must match.
export function artifactsMatch(committed, fresh) {
  return normalizeNewlines(committed) === normalizeNewlines(fresh)
}

function normalizeNewlines(text) {
  return text.replace(/\r\n/g, '\n')
}
