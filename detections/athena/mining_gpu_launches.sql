-- GPU abuse: successful launches of GPU / accelerator instances by anyone
-- other than the platform.
-- Python equivalent: python -m detect mining --cloudtrail ...
--
-- Expected table: cloudtrail_logs (see iam_protected_role_tampering.sql for
-- the full schema; columns used here):
--   useridentity struct<type:string, arn:string, username:string,
--                       sessioncontext:struct<sessionissuer:struct<username:string>>>
--   eventtime string, eventsource string, eventname string, awsregion string,
--   errorcode string, sourceipaddress string, requestparameters string,
--   recipientaccountid string, day string (partition, 'yyyy/MM/dd')
--
-- Families: p (NVIDIA training), g (graphics/inference), inf/trn (AWS
-- accelerators), dl (Gaudi), vt (video). Add the types a lab legitimately
-- uses to the allow list. Failed launches (denied by an SCP) are excluded
-- here; query them separately if you want to see who is trying.

WITH launches AS (
    SELECT
        recipientaccountid                                           AS account_id,
        coalesce(useridentity.sessioncontext.sessionissuer.username,
                 useridentity.username, useridentity.arn)            AS principal,
        awsregion,
        from_iso8601_timestamp(eventtime)                            AS event_time,
        json_extract_scalar(requestparameters, '$.instanceType')     AS instance_type,
        coalesce(
            TRY_CAST(json_extract_scalar(requestparameters,
                     '$.instancesSet.items[0].maxCount') AS integer), 1)  AS instance_count
    FROM cloudtrail_logs
    WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
      AND eventsource = 'ec2.amazonaws.com'
      AND eventname = 'RunInstances'
      AND errorcode IS NULL
)
SELECT
    account_id,
    principal,
    sum(instance_count)                         AS gpu_instances,
    array_agg(DISTINCT awsregion)               AS regions,
    array_agg(DISTINCT instance_type)           AS instance_types,
    min(event_time)                             AS first_launch,
    CASE WHEN sum(instance_count) >= 4 OR count(DISTINCT awsregion) > 1
         THEN 'high' ELSE 'medium' END          AS severity
FROM launches
WHERE regexp_like(instance_type, '^(p\d|g\d|inf\d|trn\d|dl\d|vt\d)')
  AND instance_type NOT IN ('g4dn.xlarge')      -- allow list: types labs really need
  AND principal NOT IN ('PlatformAutomation')   -- trusted platform roles
GROUP BY account_id, principal
ORDER BY gpu_instances DESC;
