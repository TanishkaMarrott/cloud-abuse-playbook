-- Outbound mail spam: hosts contacting many distinct mail servers on SMTP
-- ports. Rejected flows are included because they show intent even when the
-- traffic was blocked.
-- Python equivalent: python -m detect smtp --flows ... --min-destinations 20
--
-- Expected table: vpc_flow_logs (see egress_by_account_day.sql for the full
-- schema; columns used here):
--   account_id string, interface_id string, instance_id string,
--   srcaddr string, dstaddr string, dstport int, start bigint, action string,
--   day string (partition, 'yyyy/MM/dd')
--
-- Add your approved relays (for example an email-sending service endpoint
-- range) to the NOT IN list. A real application sends through one or two
-- relays; a spam bot talks to hundreds of recipient mail servers directly.

SELECT
    account_id,
    coalesce(instance_id, interface_id)                   AS host,
    count(DISTINCT dstaddr)                               AS distinct_mail_servers,
    array_agg(DISTINCT dstport)                           AS ports,
    count_if(action = 'ACCEPT')                           AS flows_accepted,
    count_if(action = 'REJECT')                           AS flows_rejected,
    min(from_unixtime(start))                             AS first_seen,
    max(from_unixtime(start))                             AS last_seen,
    CASE WHEN contains(array_agg(dstport), 25) THEN 'high' ELSE 'medium' END AS severity
FROM vpc_flow_logs
WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
  AND dstport IN (25, 465, 587, 2525)
  AND dstaddr NOT IN ('198.51.100.25')                  -- approved relays
  AND regexp_like(srcaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
  AND NOT regexp_like(dstaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
GROUP BY 1, 2
HAVING count(DISTINCT dstaddr) >= 20
ORDER BY distinct_mail_servers DESC;
