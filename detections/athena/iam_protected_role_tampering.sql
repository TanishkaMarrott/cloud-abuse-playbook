-- IAM backdoors: changes to protected roles, and roles made assumable by
-- accounts outside the organization.
-- Python equivalent: python -m detect iam --cloudtrail ... (rules
-- protected_role_modified, protected_role_attempt, foreign_trust)
--
-- Expected table: cloudtrail_logs (Athena engine v3), the table from the AWS
-- CloudTrail-in-Athena docs, organization trail covering all member accounts:
--
--   eventversion        string
--   useridentity        struct<type:string, principalid:string, arn:string,
--                              accountid:string, invokedby:string,
--                              accesskeyid:string, username:string,
--                              sessioncontext:struct<
--                                attributes:struct<mfaauthenticated:string,
--                                                  creationdate:string>,
--                                sessionissuer:struct<type:string,
--                                  principalid:string, arn:string,
--                                  accountid:string, username:string>>>
--   eventtime           string    -- ISO-8601, e.g. 2026-03-02T12:45:00Z
--   eventsource         string
--   eventname           string
--   awsregion           string
--   sourceipaddress     string
--   useragent           string
--   errorcode           string
--   errormessage        string
--   requestparameters   string    -- JSON text
--   responseelements    string    -- JSON text
--   eventid             string
--   recipientaccountid  string
--   day                 string    -- partition, 'yyyy/MM/dd'
--
-- Edit the two lists below: the roles you protect, and the platform roles
-- allowed to change them. The foreign_trust check compares every 12-digit
-- account ID in the new trust policy with the account the role lives in; join
-- against your organization's account list to also allow sibling accounts.

WITH params AS (
    SELECT
        ARRAY['OrganizationAccountAccessRole', 'PlatformAutomation'] AS protected_roles,
        ARRAY['PlatformAutomation']                                  AS trusted_roles
),
iam_events AS (
    SELECT
        from_iso8601_timestamp(eventtime)                            AS event_time,
        recipientaccountid                                           AS account_id,
        useridentity.type                                            AS identity_type,
        coalesce(useridentity.sessioncontext.sessionissuer.username,
                 useridentity.username, useridentity.arn)            AS principal,
        eventname,
        errorcode,
        sourceipaddress,
        json_extract_scalar(requestparameters, '$.roleName')         AS role_name,
        coalesce(json_extract_scalar(requestparameters, '$.policyDocument'),
                 json_extract_scalar(requestparameters, '$.assumeRolePolicyDocument'))
                                                                     AS trust_doc,
        eventid
    FROM cloudtrail_logs
    WHERE day BETWEEN '2026/03/01' AND '2026/03/07'
      AND eventsource = 'iam.amazonaws.com'
      AND eventname IN (
          'UpdateAssumeRolePolicy', 'PutRolePolicy', 'DeleteRolePolicy',
          'AttachRolePolicy', 'DetachRolePolicy', 'PutRolePermissionsBoundary',
          'DeleteRolePermissionsBoundary', 'UpdateRole', 'DeleteRole',
          'TagRole', 'UntagRole', 'CreateRole')
)
SELECT
    e.event_time,
    e.account_id,
    e.principal,
    e.eventname,
    e.role_name,
    e.errorcode,
    e.sourceipaddress,
    CASE
        WHEN contains(p.protected_roles, e.role_name) AND e.errorcode IS NOT NULL
            THEN 'protected_role_attempt'
        WHEN contains(p.protected_roles, e.role_name)
            THEN 'protected_role_modified'
        ELSE 'foreign_trust'
    END AS rule,
    filter(regexp_extract_all(coalesce(e.trust_doc, ''), '\d{12}'),
           x -> x <> e.account_id) AS foreign_accounts,
    e.eventid
FROM iam_events e
CROSS JOIN params p
WHERE e.identity_type <> 'AWSService'
  AND NOT contains(p.trusted_roles, e.principal)
  AND NOT coalesce(e.principal LIKE 'AWSServiceRoleFor%', false)
  AND (
        (e.eventname <> 'CreateRole' AND contains(p.protected_roles, e.role_name))
     OR (e.errorcode IS NULL
         AND e.eventname IN ('CreateRole', 'UpdateAssumeRolePolicy')
         AND (cardinality(filter(regexp_extract_all(coalesce(e.trust_doc, ''), '\d{12}'),
                                 x -> x <> e.account_id)) > 0
              OR regexp_like(coalesce(e.trust_doc, ''), '"AWS"\s*:\s*"\*"')))
  )
ORDER BY e.event_time;
