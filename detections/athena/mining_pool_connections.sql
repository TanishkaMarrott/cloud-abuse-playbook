-- Crypto-mining: long-lived outbound connections to common mining-pool ports.
-- Python equivalent: python -m detect mining --flows ... --min-minutes 30
--
-- Expected table: vpc_flow_logs (see egress_by_account_day.sql for the full
-- schema; columns used here):
--   account_id string, interface_id string, instance_id string,
--   srcaddr string, dstaddr string, dstport int, bytes bigint,
--   start bigint, "end" bigint, action string,
--   day string (partition, 'yyyy/MM/dd')
--
-- Miners keep one Stratum connection open for hours and send little data, so
-- this sums connection time, not bytes. Ports 3333 and 8888 are also common
-- dev-server ports; requiring an *outbound* connection to the internet and a
-- minimum duration removes most of that noise. Corroborate with DNS query
-- logs (pool hostnames) or host telemetry before acting on this alone.

SELECT
    account_id,
    coalesce(instance_id, interface_id)                    AS host,
    dstaddr,
    dstport,
    round(sum("end" - start) / 60.0, 1)                    AS connected_minutes,
    round(sum(bytes) / 1e6, 2)                             AS mb,
    min(from_unixtime(start))                              AS first_seen,
    max(from_unixtime("end"))                              AS last_seen
FROM vpc_flow_logs
WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
  AND action = 'ACCEPT'
  AND dstport IN (3333, 4444, 5555, 7777, 9999, 14433, 14444, 45560, 45700)
  AND regexp_like(srcaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
  AND NOT regexp_like(dstaddr,
      '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
GROUP BY 1, 2, 3, 4
HAVING sum("end" - start) >= 30 * 60
ORDER BY connected_minutes DESC;
