# Single sign-on and access control

Extends the REST contract in architecture.md. This file wins where they differ.

## Concepts

- **Environment**: a per-organisation list (seeded: development, staging, production).
  Slug `^[a-z0-9][a-z0-9-]{0,39}$`. The same application in two environments is two
  projects: unique key (org, name, environment). `""` means unassigned.
- **Role**, each including the previous one:

  | Role | Adds |
  |---|---|
  | viewer | read projects, findings, scans, packages |
  | developer | start a scan |
  | member | ignore/reopen findings; create, edit, delete projects |
  | admin | org-wide only: users, groups, grants, tokens, SSO, environments, feature flags, fix deadlines, audit |

- **Grant** = subject (user or group) + role + scope. Scope is a project (exact name, or a
  prefix ending in `*`; null = all) and an environment (null = all, including unassigned).
  Both must match. Admin grants cannot have a scope.
- **Organisation role** `users.role`: none, viewer, developer, member, admin; applies to every project.
- Effective role on a project = the highest of organisation role and matching grants
  (own and through groups). There are no deny rules. No role = the project does not exist
  for the caller: 404, absent from lists, counts, trends, search and totals. Visible but
  insufficient role = 403. Permissions are read on every request, so revoking is immediate.
- API tokens: ingest only (`POST /api/ingest`), limited to the token's own scope. Other endpoints and ingest outside scope = 403.

- Group memberships that come from SSO count only in sessions started through SSO.
- Creating a project for a repository on the host of WARDORI_GIT_TOKEN needs an
  organisation-wide member role, because the token can read every repository it was given.
- Letting Wardori open issues in the repository of a project needs an organisation-wide member role too, for the
  same reason. After that, members of the project can do it. A new repository has to be confirmed again.
- An email address belongs to one organisation on the server. The GitHub webhook secret, the
  Slack webhook and login limits are server-wide. Run separate servers for organisations that
  must not affect each other at all.

## SSO (OpenID Connect, one provider per organisation)

Authorization code flow with PKCE, state and nonce; state is single use, expires after
10 minutes and is bound to the browser by a cookie. Issuer must be https and resolve to a public
address unless WARDORI_ALLOW_PRIVATE_SSO=1. Shared Entra issuers (`common`,
`organizations`, `consumers`) are refused. Client secret is AES-256-GCM encrypted with
WARDORI_SECRET_KEY (32 bytes, base64); without the key SSO cannot be configured. The secret is
never returned, and changing the issuer needs a new secret.

Identity key is (org, issuer, subject), never the email alone. First login: links to an existing
user of the same organisation with that email, else creates a user with the default role.
Refused when: email missing, `email_verified` is missing or not true, domain not in allowedDomains (when set),
or the email belongs to another organisation. Every login replaces the user's SSO-managed group
memberships with those in the groups claim that match a group's externalName; manual
memberships stay. SSO sessions last 12 hours. requireSso blocks passwords for everybody except
users whose organisation role is admin (emergency access).

## API (admin unless noted)

    GET    /api/auth-config (public) -> {sso:{enabled,org|null,label|null}}   org/label only when the server has one organisation
    GET    /api/sso/start?org=NAME&return=/path (public) -> 302 to the provider
    GET    /api/sso/callback/{org} (public) -> 303 to return, or /login?sso_error=unavailable|denied|expired|not_allowed|failed
    GET    /api/sso -> {configured,available,enabled,issuer,clientId,secretSet,label,allowedDomains:[],groupsClaim,defaultRole,requireSso,redirectUrl}
                     available = secret key is set
    PUT    /api/sso {enabled,issuer,clientId,clientSecret?,label,allowedDomains,groupsClaim,defaultRole,requireSso} -> same as GET   (validates by discovery)
    DELETE /api/sso
    GET    /api/environments (any user) -> [{name,projects}]     POST {name}     DELETE /api/environments/{name} (409 when used by a project or grant)
    GET    /api/groups -> [{id,name,externalName|null,members:[{id,email,via:"manual"|"sso"}]}]
    POST   /api/groups {name,externalName|null,memberIds}   PUT /api/groups/{id} same body (memberIds = manual members)   DELETE /api/groups/{id}
    GET    /api/grants -> [{id,subjectType:"user"|"group",subjectId,subjectName,role,project|null,environment|null,createdAt,createdBy}]
    POST   /api/grants {subjectType,subjectId,role,project,environment}   DELETE /api/grants/{id}
    GET    /api/users -> [{id,email,role,org,hasPassword,sso}]   POST {email,password,role}   PATCH /api/users/{id} {role}   DELETE
    GET    /api/users/{id}/access -> {orgRole,projects:[{id,name,environment,role,via:["organisation role","grant","group NAME"]}]}
    POST   /api/me/password {current,new} (any user with a password) -> 204, ends the user's other sessions
    GET    /api/tokens -> adds project|null, environment|null, expiresAt|null     POST {name,project,environment,expiresInDays|null}

    GET    /api/features -> every flag as true or false, and slackConfigured     PATCH with the flags to change -> same as GET
                     flags: manualScan, scheduledScan, webhookScan, reportUpload, scanDependencies, scanCode, scanSecrets, scanSecretHistory, checkKeys, scanConfig,
                     scanLicenses, ignoreIssues, aiExport, packages, trends, sla, slaSlack, slackNew, riskOwner, export, tickets,
                     staleProjects, upgrades, weeklyReport, automation, aiTriage
                     409: slaSlack needs sla and WARDORI_SLACK_WEBHOOK; weeklyReport needs WARDORI_SLACK_WEBHOOK; turning sla off turns slaSlack off; one scan* flag must stay on
                     the routes of a feature that is off answer 409 "this feature is turned off", after the permission checks
    GET    /api/sla -> {critical,high,medium,low}: days 1-3650, or null for no deadline     PUT with all four -> same as GET
    GET    /api/stale-projects -> {days}: days 1-365     PUT {days} -> same as GET
    GET    /api/report-schedule -> {day,hour}: day 1 (Monday) to 7, hour 0-23 in UTC     PUT {day,hour} -> same as GET
    POST   /api/report-schedule/test -> 204, sends the weekly report to Slack now
                     409 while weeklyReport is off or without WARDORI_SLACK_WEBHOOK; 429 after 5 in 15 minutes; 502 when Slack refuses it
    GET    /api/upgrades?project=&environment=&severity=&kind=sca,container&kev=1&q=&limit=&offset= (any user)
                     -> {items,total,issues,unfixable}; an item has all open issues of one package version in one file
    GET    /api/upgrades/ai-markdown?project=&environment= (any user) -> text for an assistant; needs aiExport too
    GET    /api/projects?stale=1 (any user): 409 while staleProjects is off
    GET    /api/findings?overdue=1 (any user): 409 while sla is off
    GET    /api/findings?status=ignored&expiring=1-365|never (any user): ignores that end within that many days, or never; sort=expiry
    GET    /api/findings/export?format=csv|html&(filters of /api/findings) (any user) -> file, status open unless given
                     413 above 10,000 issues or 20 MB; 429 while two other exports run
    GET    /api/report?days=7|30|90&environment= (any user) -> HTML file with numbers of the projects that the user can see, 30 days unless given
                     409 while export is off
    GET    /api/projects/{id}/owners (member) -> [{id,email}]: everyone who can see the project
    PATCH  /api/findings/{id} {status:"ignored",reason,until|null,owner?}: owner is a user id, the caller when it is missing
                     409 when the project's policy file ignores the finding
    GET    /api/automation/rules -> [{id,name,enabled,action,conditions,createdAt,createdBy,ignoring,waiting,lastError,lastErrorAt}]
    POST   /api/automation/rules {name,enabled?,action,conditions} -> 201 (409 when automation off, limit 50, duplicate name, or ticket/ignore flag off)
    PUT    /api/automation/rules/{id} {name,enabled,action,conditions} -> 200 (full replace)
    DELETE /api/automation/rules/{id}?reopen=true|false -> 204 (reopen=true reopens issues ignored by the rule)
    POST   /api/automation/rules/preview {action,conditions} -> {matches,examples:[{id,title,projectName}]} (up to 5)
    Finding -> ignoredBy "user"|"policy"|"rule"|"", owner {id,email,hasAccess}|null. 409 for owner and expiring while riskOwner is off

    GET    /api/ai -> {available,configured,keySet,model,dailyLimit,usedToday,models}     available = secret key is set
    PUT    /api/ai {key?,model,dailyLimit:1-1000} -> same as GET, after Anthropic accepted the key for the model     DELETE /api/ai
                     400 when it refuses the key or the model; 502 when it cannot be asked
    POST   /api/findings/{id}/suggestion {} (member) -> {verdict:"likely_real"|"likely_not_a_problem"|"unclear",reason,checks,model,createdBy,createdAt,outdated}
                     409: AI triage is off or not set up, the issue is fixed, a secret or a licence, or somebody is asking about it already
                     429: the daily limit is reached. 502: no usable answer. 503: the limit of the key at Anthropic is reached
    GET    /api/findings/{id} -> adds suggestion|null and canSuggest

    GET    /api/jira -> {configured,available,site,email,projectKey,issueType,tokenSet}     available = secret key is set
    PUT    /api/jira {site,email,token?,projectKey,issueType} -> same as GET   (token again when site or email changes)     DELETE /api/jira
    GET    /api/trackers/{gitlab|redmine|webhook} -> {configured,available,site,project,tokenSet}
    PUT    /api/trackers/{gitlab|redmine|webhook} {site,project,token?} -> same as GET   (token again when site changes)     DELETE /api/trackers/{gitlab|redmine|webhook}
                     webhook: site is its whole address, project what links to tickets start with, or empty
    POST   /api/findings/{id}/ticket {target:"jira"|"github"|"gitlab"|"redmine"|"webhook",retry?} (member) -> ticket
                     409: tickets are off, the issue is not open or has a ticket, the target is not set up, the repository or project is public
                     502: the tracker refused it (the ticket is null again) or did not answer (its status is "unknown")
    PUT    /api/findings/{id}/ticket {url} (member) -> ticket: the link to a ticket whose status is "unknown"
                     or "done" without a url, which is how a webhook takes one; url starts with linkBase
    Finding -> ticket {target,status:"creating"|"done"|"unknown",url,createdBy,createdAt,linkBase?}|null, and GET /api/findings/{id} ticketTargets:[]

    GET    /api/me -> adds features {every flag}, canCreateProjects; role = effective organisation-wide role, "none" allowed
    Project -> adds environment, role (caller's effective role)
    POST   /api/projects {name,repoUrl,branch,environment}
    PATCH  /api/projects/{id} {environment?,branch?,githubIssues?} -> Project   (member in the old and the new scope; 409 on duplicate)
                     githubIssues needs the organisation-wide member role
    Project -> githubIssues "confirmed"|"unconfirmed"|"" (this server cannot open issues in the repository)
    Issue  -> adds environment, canTriage, dueAt|null, overdue
    GET    /api/projects, /api/overview, /api/findings accept ?environment= ("-" = unassigned)
    model.Report -> environment; unknown environment on ingest = 422
