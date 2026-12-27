-- Data egress abuse, drill-down: where did one account's traffic go, and from
-- which host? Run after egress_by_account_day.sql flags an account.
--
-- Expected table: vpc_flow_logs (same schema as egress_by_account_day.sql):
--   account_id string, interface_id string, instance_id string,
--   srcaddr string, dstaddr string, srcport int, dstport int, bytes bigint,
--   start bigint, "end" bigint, action string, flow_direction string,
--   day string (partition, 'yyyy/MM/dd')
--
-- Reading the result:
--   * one host, many destinations, high source port reuse (1080, 3128, 8080)
--     -> the host is acting as a proxy or VPN exit;
--   * one host, few destinations, steady rate for hours -> streaming/restreaming
--     or bulk upload;
--   * destination is a known artifact/package mirror -> probably legitimate.

SELECT
    coalesce(instance_id, interface_id)          AS source,
    srcport,
    dstaddr,
    dstport,
    round(sum(bytes) / 1e9, 2)                   AS gb,
    count(*)                                     AS flow_records,
    min(from_unixtime(start))                    AS first_seen,
    max(from_unixtime("end"))                    AS last_seen
FROM vpc_flow_logs
WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
  AND account_id = '111122223333'                 -- the flagged account
  AND action = 'ACCEPT'
  AND regexp_like(srcaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
  AND NOT regexp_like(dstaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
GROUP BY 1, 2, 3, 4
ORDER BY gb DESC
LIMIT 50;
