-- Data egress abuse: accounts sending more than N GB to the internet per day.
-- Python equivalent: python -m detect egress --flows ... --threshold-gb 50
--
-- Expected table: vpc_flow_logs (Athena engine v3), VPC Flow Logs in a custom
-- format that includes instance_id and flow_direction.
--
--   version        int
--   account_id     string
--   interface_id   string
--   srcaddr        string
--   dstaddr        string
--   srcport        int
--   dstport        int
--   protocol       bigint
--   packets        bigint
--   bytes          bigint
--   start          bigint    -- epoch seconds
--   "end"          bigint    -- epoch seconds
--   action         string    -- ACCEPT | REJECT
--   log_status     string
--   instance_id    string
--   flow_direction string    -- ingress | egress
--   day            string    -- partition, 'yyyy/MM/dd' (partition projection)
--
-- "Internal" means RFC 1918, 100.64.0.0/10, link-local and loopback. Egress =
-- internal source, non-internal destination. This also counts NAT gateway
-- ENIs, so traffic leaving through a NAT is counted once, at the NAT.
-- Change the day range and the threshold (bytes) to suit.

WITH flows AS (
    SELECT
        account_id,
        instance_id,
        interface_id,
        dstaddr,
        dstport,
        bytes,
        date(from_unixtime(start)) AS flow_date
    FROM vpc_flow_logs
    WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
      AND action = 'ACCEPT'
      AND regexp_like(srcaddr,
          '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
      AND NOT regexp_like(dstaddr,
          '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.|127\.)')
)
SELECT
    account_id,
    flow_date,
    round(sum(bytes) / 1e9, 1)                       AS egress_gb,
    count(DISTINCT dstaddr)                          AS distinct_destinations,
    count(DISTINCT coalesce(instance_id, interface_id)) AS sources,
    array_agg(DISTINCT dstport) FILTER (WHERE dstport < 1024) AS low_dst_ports
FROM flows
GROUP BY account_id, flow_date
HAVING sum(bytes) >= 50e9          -- 50 GB
ORDER BY egress_gb DESC;
