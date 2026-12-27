-- IAM backdoors: new IAM users / keys / console passwords created by sandbox
-- users, and any API activity in an account while no session was active.
-- Python equivalent: python -m detect iam --cloudtrail ... --sessions ...
-- (rules persistence_credential and activity_after_session)
--
-- Expected tables:
--
-- cloudtrail_logs (see iam_protected_role_tampering.sql for the full schema;
-- columns used here):
--   useridentity  struct<type:string, arn:string, username:string,
--                        sessioncontext:struct<sessionissuer:struct<username:string>>>
--   eventtime string, eventsource string, eventname string, errorcode string,
--   sourceipaddress string, requestparameters string, recipientaccountid string,
--   day string (partition, 'yyyy/MM/dd')
--
-- platform_sessions: one row per account hand-out, exported from the
-- platform's own database (for example as daily Parquet to S3):
--   account_id     string
--   session_id     string
--   user_id        string
--   session_start  timestamp
--   session_end    timestamp   -- actual end (expiry or early release)
--
-- Output: one row per finding. "near_session_end" marks credentials created
-- in the last 30 minutes of a session, the usual time to plant a backdoor.

WITH ct AS (
    SELECT
        from_iso8601_timestamp(eventtime)                            AS event_time,
        recipientaccountid                                           AS account_id,
        useridentity.type                                            AS identity_type,
        coalesce(useridentity.sessioncontext.sessionissuer.username,
                 useridentity.username, useridentity.arn)            AS principal,
        eventname,
        errorcode,
        sourceipaddress,
        json_extract_scalar(requestparameters, '$.userName')         AS target_user
    FROM cloudtrail_logs
    WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
),
human AS (
    SELECT * FROM ct
    WHERE identity_type <> 'AWSService'
      AND principal NOT IN ('PlatformAutomation')              -- trusted platform roles
      AND principal NOT LIKE 'AWSServiceRoleFor%'
),
persistence AS (
    SELECT
        'persistence_credential'                                AS rule,
        h.account_id,
        h.principal,
        h.eventname,
        h.target_user,
        h.event_time                                            AS first_seen,
        h.event_time                                            AS last_seen,
        CAST(1 AS bigint)                                       AS calls,
        coalesce(bool_or(h.event_time >= s.session_end - INTERVAL '30' MINUTE), false)
                                                                AS near_session_end
    FROM human h
    LEFT JOIN platform_sessions s
      ON s.account_id = h.account_id
     AND h.event_time BETWEEN s.session_start AND s.session_end
    WHERE h.eventname IN ('CreateUser', 'CreateAccessKey', 'CreateLoginProfile',
                          'UpdateLoginProfile')
      AND h.errorcode IS NULL
    GROUP BY h.account_id, h.principal, h.eventname, h.target_user, h.event_time
),
outside AS (
    SELECT h.*
    FROM human h
    WHERE NOT EXISTS (
        SELECT 1 FROM platform_sessions s
        WHERE s.account_id = h.account_id
          AND h.event_time BETWEEN s.session_start - INTERVAL '5' MINUTE
                               AND s.session_end + INTERVAL '5' MINUTE
    )
),
after_session AS (
    SELECT
        'activity_after_session' AS rule,
        account_id, principal,
        array_join(array_agg(DISTINCT eventname), ',') AS eventname,
        array_join(array_agg(DISTINCT sourceipaddress), ',') AS target_user,
        min(event_time) AS first_seen, max(event_time) AS last_seen, count(*) AS calls,
        CAST(NULL AS boolean) AS near_session_end
    FROM outside
    GROUP BY account_id, principal
)
SELECT * FROM persistence
UNION ALL
SELECT * FROM after_session   -- target_user holds source IPs for this rule
ORDER BY first_seen;
