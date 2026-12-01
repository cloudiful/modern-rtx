WITH ranked AS (
    SELECT id,
           CASE WHEN sender_id = $1 THEN recipient_id ELSE sender_id END AS peer_id,
           created_at, body, route,
           row_number() OVER (
               PARTITION BY CASE WHEN sender_id = $1 THEN recipient_id ELSE sender_id END
               ORDER BY created_at DESC, id DESC
           ) AS position
    FROM messages
    WHERE sender_id = $1 OR recipient_id = $1
)
SELECT peer_id, ranked.created_at, body, route,
       COALESCE(accounts.native_enrolled, false) AS native
FROM ranked LEFT JOIN accounts ON accounts.id = ranked.peer_id
WHERE position = 1
ORDER BY ranked.created_at DESC, ranked.id DESC
LIMIT $2
