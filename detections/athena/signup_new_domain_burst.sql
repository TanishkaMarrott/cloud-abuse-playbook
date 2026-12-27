-- Bulk fake sign-ups: bursts of sign-ups from email domains first seen
-- recently.
-- Python equivalent: python -m detect signups --signups ... --new-days 7
--                    --window-hours 24 --min-signups 10
--
-- Expected table: app_signups, exported from the platform's user database
-- (not CloudTrail):
--   user_id     string
--   email       string
--   created_at  timestamp   -- UTC
--   source_ip   string
--   user_agent  string
--
-- "First seen" is computed over the whole table, so keep enough history
-- (60+ days) for established domains to count as established. The burst size
-- uses a rolling 24-hour window ending at each sign-up. Severity is high when
-- most of the burst comes from three or fewer networks (/24 for IPv4, /48
-- for IPv6).

WITH s AS (
    SELECT
        user_id,
        lower(split_part(email, '@', 2))                                AS domain,
        created_at,
        CASE WHEN strpos(source_ip, ':') > 0
             -- IPv6: first three hextets as a rough /48 (assumes no '::' in them)
             THEN array_join(slice(split(source_ip, ':'), 1, 3), ':')
             ELSE regexp_replace(source_ip, '\.\d+$', '.0/24')
        END                                                             AS network
    FROM app_signups
),
domain_age AS (
    SELECT domain, min(created_at) AS first_seen, count(*) AS total_signups
    FROM s GROUP BY domain
),
windowed AS (
    SELECT
        s.*,
        count(*) OVER (
            PARTITION BY s.domain ORDER BY s.created_at
            RANGE BETWEEN INTERVAL '24' HOUR PRECEDING AND CURRENT ROW
        ) AS signups_24h
    FROM s
),
peaks AS (
    SELECT domain, max_by(created_at, signups_24h) AS burst_end, max(signups_24h) AS burst_size
    FROM windowed GROUP BY domain
),
burst_networks AS (
    SELECT w.domain, w.network, count(*) AS n
    FROM windowed w JOIN peaks p ON p.domain = w.domain
    WHERE w.created_at BETWEEN p.burst_end - INTERVAL '24' HOUR AND p.burst_end
    GROUP BY w.domain, w.network
),
net_share AS (
    SELECT domain,
           count(*) AS distinct_networks,
           sum(n) FILTER (WHERE rk <= 3) * 1.0 / sum(n) AS top3_network_share
    FROM (SELECT *, row_number() OVER (PARTITION BY domain ORDER BY n DESC) AS rk
          FROM burst_networks)
    GROUP BY domain
)
SELECT
    p.domain,
    a.first_seen,
    p.burst_end,
    p.burst_size,
    a.total_signups,
    n.distinct_networks,
    round(n.top3_network_share, 2) AS top3_network_share,
    CASE WHEN n.top3_network_share >= 0.5 THEN 'high' ELSE 'medium' END AS severity
FROM peaks p
JOIN domain_age a ON a.domain = p.domain
JOIN net_share n  ON n.domain = p.domain
WHERE a.first_seen >= (SELECT max(created_at) FROM app_signups) - INTERVAL '7' DAY
  AND p.burst_size >= 10
ORDER BY p.burst_size DESC;
