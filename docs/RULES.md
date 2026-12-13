# Detection rules

**218 rules across 28 log sources.**

> Generated from the rules tree by `make docs`. Do not edit by hand —
> `TestRules_CatalogIsUpToDate` fails if this file and the rules disagree.

## How to read an alert

An alert arrives as one `detection.alert.v1` message on the shared
`detections-alerts` queue, carrying the rule that fired, the record that
fired it, and where that record came from:

```json
{"schema_version":"detection.alert.v1","id":"det_…","alerted_at":"…",
 "log_source":"aws",
 "rule":{"id":"…","title":"…","level":"high","tags":[…],"file":"aws/….yml"},
 "provenance":{"bucket":"filtered-…","key":"aws/date=…/….ndjson.gz",
               "event_index":0,"sqs_message_id":"…"},
 "event":{…the record as Vector wrote it…},"event_sha256":"…"}
```

Three things worth knowing when triaging:

- **`rule.id` is the join key back to this page.** Find the rule below by
  its id to get the description, the false positives and the exact match
  condition.
- **`id` is content-derived**, from the rule id plus the object key and
  the record's index within it — never the clock. The same detection redelivered
  produces a byte-identical id, so duplicates are duplicates and consumers
  upsert on it.
- **`provenance` locates the original record**, so you can pull the
  surrounding events out of the filtered bucket for context.

## What these rules cannot do

Matching is **stateless and single-event**: each record is evaluated on its own.
Aggregations, `timeframe` and correlation rules are rejected when the
ruleset loads, rather than silently half-working.

So there are no brute-force, rate-spike or impossible-travel detections here,
and there cannot be until the engine keeps cross-event state. Anything of that
shape has to be expressed as a single record — usually by having the producer
compute the fact and emit it.

Wildcards also do not work in a value: `*` is matched literally. See
`rules/README.md`.

## Coverage

| Log source | 🔴 critical | 🟠 high | 🟡 medium | 🔵 low | ⚪ informational | **Total** |
|---|---:|---:|---:|---:|---:|---:|
| [`alb`](#alb) | – | 1 | – | – | – | **1** |
| [`argocd`](#argocd) | – | 3 | 3 | – | – | **6** |
| [`aws`](#aws) | 1 | 22 | 12 | 12 | – | **47** |
| [`certmanager`](#certmanager) | – | 2 | 3 | – | – | **5** |
| [`cloudflare`](#cloudflare) | – | 1 | 1 | – | – | **2** |
| [`dns`](#dns) | – | – | 2 | – | – | **2** |
| [`entra`](#entra) | – | 5 | 16 | – | – | **21** |
| [`falco`](#falco) | – | 1 | 2 | 1 | – | **4** |
| [`findings`](#findings) | 1 | 4 | – | – | – | **5** |
| [`gatekeeper`](#gatekeeper) | – | – | 1 | 1 | – | **2** |
| [`gcp`](#gcp) | 1 | 1 | – | 1 | – | **3** |
| [`github`](#github) | 1 | 2 | – | – | – | **3** |
| [`k8s`](#k8s) | 8 | 11 | 5 | 3 | – | **27** |
| [`keycloak`](#keycloak) | – | 1 | 5 | 2 | – | **8** |
| [`m365`](#m365) | – | 1 | 4 | – | – | **5** |
| [`mail`](#mail) | – | 2 | 2 | 1 | – | **5** |
| [`okta`](#okta) | – | 5 | 15 | 1 | 1 | **22** |
| [`onepassword`](#onepassword) | – | 2 | 1 | – | – | **3** |
| [`openappsec`](#openappsec) | – | 1 | 1 | – | – | **2** |
| [`osquery`](#osquery) | – | 5 | 5 | 1 | – | **11** |
| [`postgres`](#postgres) | – | 1 | 3 | 1 | – | **5** |
| [`scanner`](#scanner) | – | 3 | 1 | – | – | **4** |
| [`slack`](#slack) | – | – | 2 | – | – | **2** |
| [`traefik`](#traefik) | – | 2 | 2 | 2 | – | **6** |
| [`trivy`](#trivy) | – | 2 | 2 | – | – | **4** |
| [`waf`](#waf) | – | – | 1 | 1 | – | **2** |
| [`wazuh`](#wazuh) | – | 2 | 4 | 3 | – | **9** |
| [`workspace`](#workspace) | 2 | – | – | – | – | **2** |
| **Total** | **14** | **80** | **93** | **30** | **1** | **218** |

---

## alb

### 🟠 high — Load Balancer Negotiated Legacy TLS

`c41a9e57-3082-4db6-8f2a-6e7d05b93c18` · [`rules/alb/alb_legacy_tls_negotiated.yml`](../rules/alb/alb_legacy_tls_negotiated.yml) · 7 tests (3 firing)

> **Status: experimental.**

A client completed a TLS handshake with a load balancer using TLSv1, TLSv1.1, SSLv3 or SSLv2. Not an attempt -- a negotiated connection, which means the listener's security policy still permits it. Measured across a full day of the ALB connection lane, the current count is zero: every connection negotiates TLSv1.2 or TLSv1.3. That makes this a sentinel rather than a monitor. It costs nothing while the estate stays correct, and it fires on the day a listener policy is loosened or a new load balancer is created from an old template. Written as an explicit list of bad versions rather than "not TLSv1.2 or 1.3", so a connection that carries no tls_protocol at all -- a plain HTTP listener, or a handshake that never completed -- cannot trip it.

**Fires when** `log_type` is `alb_connection` and `tls_protocol` is one of `TLSv1`, `TLSv1.1`, `SSLv3`, `SSLv2`

**Likely false positives**

- A deliberate exception for a legacy partner integration. If one exists it should be a listener with its own policy and its own documented owner, and that elb name belongs in a filter here rather than in this note.

**ATT&CK** attack.credential_access, attack.t1040

---

## argocd

### 🟠 high — Argo CD Admin Login

`93e2a1db-28f0-4d18-8d91-71a745f2c8a5` · [`rules/argocd/argocd_admin_login.yml`](../rules/argocd/argocd_admin_login.yml) · 3 tests (1 firing)

> **Status: experimental.**

Someone created an Argo CD session as the built-in admin account. The admin account should be disabled in favour of SSO; a login here is either a break-glass use or a stolen initial password. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** `grpc.service` is `session.SessionService` and `grpc.method` is `Create` and `grpc.code` is `OK` and `grpc.request.content` contains `"username":"admin"`

**Likely false positives**

- Break-glass administration.

**ATT&CK** attack.initial_access, attack.t1078

### 🟠 high — Argo CD Cluster or Repository Changed

`6abb6334-be56-4463-93d5-4f6fbff7f155` · [`rules/argocd/argocd_cluster_or_repository_changed.yml`](../rules/argocd/argocd_cluster_or_repository_changed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A cluster or repository (or repository credential template) was created, updated or deleted through the Argo CD API. A new cluster hands Argo CD credentials to another environment; a new repository is a new source of manifests. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** ((`grpc.service` is `cluster.ClusterService` and `grpc.method` is one of `Create`, `Update`, `Delete`) **or** (`grpc.service` is one of `repository.RepositoryService`, `repocreds.RepoCredsService` and `grpc.method` starts with any of `Create`, `Update`, `Delete`)) **and** `grpc.code` is `OK`

**Likely false positives**

- Planned onboarding of a cluster or repository.

**ATT&CK** attack.persistence, attack.credential_access, attack.t1098

### 🟠 high — Argo CD Project With Wildcard Source or Destination

`274abe7e-4c77-49ce-b88b-0d235e5b7f9b` · [`rules/argocd/argocd_project_wildcard.yml`](../rules/argocd/argocd_project_wildcard.yml) · 3 tests (2 firing)

> **Status: experimental.**

An AppProject was created or updated with a wildcard source repository or destination server or namespace. A project with * lets its applications deploy anything anywhere, which defeats the project boundary. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** (`grpc.service` is `project.ProjectService` and `grpc.method` is one of `Create`, `Update` and `grpc.code` is `OK`) **and** `grpc.request.content` matches the regular expression any of `"(server|namespace)"\s*:\s*"\*"`, `"sourceRepos"\s*:\s*\[[^\]]*"\*"`

**Likely false positives**

- The default project, and projects deliberately left open.

**ATT&CK** attack.privilege_escalation, attack.t1098

### 🟡 medium — Argo CD Application Deleted

`0a7ccf5a-9093-4914-b5bf-c968b10e2710` · [`rules/argocd/argocd_application_deleted.yml`](../rules/argocd/argocd_application_deleted.yml) · 3 tests (1 firing)

> **Status: experimental.**

An application was deleted through the Argo CD API. With the resources finalizer (cascade) this also deletes every resource the application deployed. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** `grpc.service` is `application.ApplicationService` and `grpc.method` is `Delete` and `grpc.code` is `OK`

**Likely false positives**

- Decommissioning an application.

**ATT&CK** attack.impact, attack.t1485

### 🟡 medium — Argo CD Forced or Pruning Sync

`67ec246e-7849-46fa-8319-986c4bcf4f6d` · [`rules/argocd/argocd_sync_forced_or_pruned.yml`](../rules/argocd/argocd_sync_forced_or_pruned.yml) · 3 tests (2 firing)

> **Status: experimental.**

A sync was started with force or prune set. Force replaces resources, prune deletes cluster resources that are no longer in git; either run by hand outside the normal automated flow can remove live workloads. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** (`grpc.service` is `application.ApplicationService` and `grpc.method` is `Sync` and `grpc.code` is `OK`) **and** `grpc.request.content` contains any of `"prune":true`, `"force":true`

**Likely false positives**

- Operators cleaning up after a refactor.

**ATT&CK** attack.impact, attack.t1485

### 🟡 medium — Argo CD Permission Denied

`07d31174-03ee-4658-8c82-9ec514a30b0e` · [`rules/argocd/argocd_permission_denied.yml`](../rules/argocd/argocd_permission_denied.yml) · 2 tests (1 firing)

> **Status: experimental.**

An Argo CD API call was rejected by RBAC. One is a user trying something their role does not allow; a run of them from one account is probing. Field names are from Argo CD's documented log format and unverified against a live log line.

**Fires when** `system` is `grpc` and `grpc.code` is `PermissionDenied`

**Likely false positives**

- A user with a read-only role clicking a button.

**ATT&CK** attack.discovery, attack.t1087

---

## aws

### 🔴 critical — SSO Elevator Grant Approved By Its Own Requester

`8d4b2e57-1f96-4a83-b5c0-6e7f8a9b0c12` · [`rules/aws/sso_self_approved_grant.yml`](../rules/aws/sso_self_approved_grant.yml) · 5 tests (2 firing)

> **Status: experimental.**

A just-in-time AWS access grant through the SSO Elevator was approved by the person who requested it. The Slack approval step is the only control between an engineer and a production AWS role, so an approval that closes its own loop does not weaken that control, it removes it. approval_kind is computed in Vector (the aws parser transform) because Sigma cannot compare two fields of one record -- sigma-go does not implement |fieldref -- so this detection exists there or not at all. Requires a Vector build that emits approval_kind. Without it the field is absent and this rule cannot fire.

**Fires when** (`feed` is `sso` and `approval_kind` is `self`) **and** `operation_type` is `grant`

**Likely false positives**

- A documented break-glass grant made while the elevator is configured to permit self-approval. Still worth reading every time.

**ATT&CK** attack.privilege_escalation, attack.t1078.004

- <https://github.com/fivexl/terraform-aws-sso-elevator>

### 🟠 high — AWS Account Left The Organization

`3e8a5d71-6b29-4f04-9c15-7d2e3f4a5b61` · [`rules/aws/organization_account_left.yml`](../rules/aws/organization_account_left.yml) · 4 tests (2 firing)

> **Status: experimental.**

An account left the AWS Organization. Leaving takes the account out of scope of every service control policy, every org-wide GuardDuty detector and the org CloudTrail that feeds this detection plane, all at once. It is both a governance event and the single cleanest way to remove an account from monitoring. Adapted from TrailAlerts (Apache-2.0).

**Fires when** (`eventSource` is `organizations.amazonaws.com` and `eventName` is one of `LeaveOrganization`, `RemoveAccountFromOrganization`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- A planned account decommission or tenant split. Rare enough that each one should be reconcilable against a change record.

**ATT&CK** attack.defense_evasion

- <https://github.com/adanalvarez/TrailAlerts>

### 🟠 high — AWS Config Recording Stopped Or Deleted

`7e3d90b5-2c41-4a86-9f07-8b1a2c3d4e56` · [`rules/aws/config_recorder_stopped_or_deleted.yml`](../rules/aws/config_recorder_stopped_or_deleted.yml) · 4 tests (2 firing)

> **Status: experimental.**

AWS Config recording was stopped, or a recorder or delivery channel was deleted. Config is the record of what the estate looked like and when it changed, so switching it off removes the evidence trail for everything that follows rather than any single action. It is a standard early step once an attacker has administrative access. Security Hub control CloudWatch.9 (CIS AWS Foundations 3.9 / 4.9).

**Fires when** (`eventSource` is `config.amazonaws.com` and `eventName` is one of `StopConfigurationRecorder`, `DeleteConfigurationRecorder`, `DeleteDeliveryChannel`, `PutConfigurationRecorder`, `PutDeliveryChannel`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform reconciling the Config recorder. PutConfigurationRecorder and PutDeliveryChannel are included because a recorder reconfigured to record nothing is equivalent to one stopped, and that is not visible from the event name alone -- expect these two to be the chatty half of this rule.

**ATT&CK** attack.defense_evasion, attack.t1562.008

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-9>

### 🟠 high — AWS Console Sign-In Without MFA

`4f92a1c7-6d38-4b05-9e74-2a3b5c6d7e81` · [`rules/aws/console_login_without_mfa.yml`](../rules/aws/console_login_without_mfa.yml) · 4 tests (1 firing)

> **Status: experimental.**

A successful console sign-in where multi-factor authentication was not used. Access to this estate is federated through Google Workspace and the SSO Elevator, so an interactive console login with a password and no second factor is not how anyone is supposed to get in. It is the shape of a credential that has been reused or stolen. Security Hub control CloudWatch.3 (CIS AWS Foundations 3.2 / 4.2). SAML and role-federated sign-ins are excluded: they carry MFA at the identity provider and record MFAUsed as "No" regardless, so including them would make this rule fire on every normal login.

**Fires when** (`eventSource` is `signin.amazonaws.com` and `eventName` is `ConsoleLogin` and `responseElements.ConsoleLogin` is `Success`) **and** `additionalEventData.MFAUsed` is `No` **and not** `userIdentity.type` is one of `AssumedRole`, `FederatedUser`

**Likely false positives**

- A break-glass root sign-in, which should be rare and is separately covered at critical by root_activity_in_management_account.

**ATT&CK** attack.initial_access, attack.t1078.004

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-3>

### 🟠 high — AWS EC2 Startup Shell Script Change

`1ab3c5ed-5baf-417b-bb6b-78ca33f6c3df` · [`rules/aws/ec2_startup_script_change.yml`](../rules/aws/ec2_startup_script_change.yml) · 2 tests (1 firing)

> **Status: test.**

Detects changes to the EC2 instance startup script. The shell script will be executed as root/SYSTEM every time the specific instances are booted up.

**Fires when** `eventSource` is `ec2.amazonaws.com` and `requestParameters.attribute` is `userData` and `eventName` is `ModifyInstanceAttribute`

**Likely false positives**

- Valid changes to the startup script

**ATT&CK** attack.execution, attack.t1059.001, attack.t1059.003, attack.t1059.004

- <https://github.com/RhinoSecurityLabs/pacu/blob/866376cd711666c775bbfcde0524c817f2c5b181/pacu/modules/ec2__startup_shell_script/main.py#L9>

### 🟠 high — AWS GuardDuty Important Change

`6e61ee20-ce00-4f8d-8aee-bedd8216f7e3` · [`rules/aws/guardduty_disruption.yml`](../rules/aws/guardduty_disruption.yml) · 2 tests (1 firing)

> **Status: test.**

Detects updates of the GuardDuty list of trusted IPs, perhaps to disable security alerts against malicious IPs.

**Fires when** `eventSource` is `guardduty.amazonaws.com` and `eventName` is `CreateIPSet`

**Likely false positives**

- Valid change in the GuardDuty (e.g. to ignore internal scanners)

**ATT&CK** attack.defense-impairment, attack.t1685

- <https://github.com/RhinoSecurityLabs/pacu/blob/866376cd711666c775bbfcde0524c817f2c5b181/pacu/modules/guardduty__whitelist_ip/main.py#L9>

### 🟠 high — AWS IAM Administrator Policy Attached Or Inline Policy Written

`2d8f4a61-5e93-4c07-b12a-6f7e8d9c0a1b` · [`rules/aws/iam_admin_policy_attached.yml`](../rules/aws/iam_admin_policy_attached.yml) · 6 tests (3 firing)

> **Status: experimental.**

An administrator-grade managed policy was attached to a user, role or group, or an inline policy was written directly onto one. Both are durable privilege grants that survive the session, unlike an SSO Elevator grant which expires. Security Hub control CloudWatch.4 (CIS 3.4 / 4.4) asks for an alarm on all sixteen IAM policy change events. That is narrowed here to the administrator-granting subset and to inline policies, because in a Terraform-managed estate the full set fires on routine deploys. The rest of the control is recorded as partially covered rather than quietly claimed. Inline policies are included at the same level as admin attachment despite granting less on average: they are how privilege is added without touching a reviewed, named policy document.

**Fires when** (((`eventSource` is `iam.amazonaws.com` and `eventName` is one of `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`) **and** `requestParameters.policyArn` contains any of `AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`) **or** (`eventSource` is `iam.amazonaws.com` and `eventName` is one of `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`)) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform provisioning a new administrative role. Attributable via userIdentity.sessionContext.sessionIssuer.

**ATT&CK** attack.privilege_escalation, attack.persistence, attack.t1098.003

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-4>

### 🟠 high — AWS IAM S3Browser LoginProfile Creation

`db014773-b1d3-46bd-ba26-133337c0ffee` · [`rules/aws/iam_s3browser_loginprofile_creation.yml`](../rules/aws/iam_s3browser_loginprofile_creation.yml) · 3 tests (2 firing)

> **Status: test.**

Detects S3 Browser utility performing reconnaissance looking for existing IAM Users without a LoginProfile defined then (when found) creating a LoginProfile.

**Fires when** `eventSource` is `iam.amazonaws.com` and `eventName` is one of `GetLoginProfile`, `CreateLoginProfile` and `userAgent` contains `S3 Browser`

**Likely false positives**

- Valid usage of S3 Browser for IAM LoginProfile listing and/or creation

**ATT&CK** attack.execution, attack.persistence, attack.initial-access, attack.privilege-escalation, attack.stealth, attack.t1059.009, attack.t1078.004

- <https://permiso.io/blog/s/unmasking-guivil-new-cloud-threat-actor>

### 🟠 high — AWS IAM S3Browser User or AccessKey Creation

`db014773-d9d9-4792-91e5-133337c0ffee` · [`rules/aws/iam_s3browser_user_or_accesskey_creation.yml`](../rules/aws/iam_s3browser_user_or_accesskey_creation.yml) · 3 tests (2 firing)

> **Status: test.**

Detects S3 Browser utility creating IAM User or AccessKey.

**Fires when** `eventSource` is `iam.amazonaws.com` and `eventName` is one of `CreateUser`, `CreateAccessKey` and `userAgent` contains `S3 Browser`

**Likely false positives**

- Valid usage of S3 Browser for IAM User and/or AccessKey creation

**ATT&CK** attack.privilege-escalation, attack.execution, attack.persistence, attack.initial-access, attack.stealth, attack.t1059.009, attack.t1078.004

- <https://permiso.io/blog/s/unmasking-guivil-new-cloud-threat-actor>

### 🟠 high — AWS Identity Center Identity Provider Change

`d3adb3ef-b7e7-4003-9092-1924c797db35` · [`rules/aws/sso_idp_change.yml`](../rules/aws/sso_idp_change.yml) · 2 tests (1 firing)

> **Status: test.**

Detects a change in the AWS Identity Center (FKA AWS SSO) identity provider. A change in identity provider allows an attacker to establish persistent access or escalate privileges via user impersonation.

**Fires when** `eventSource` is one of `sso-directory.amazonaws.com`, `sso.amazonaws.com` and `eventName` is one of `AssociateDirectory`, `DisableExternalIdPConfigurationForDirectory`, `DisassociateDirectory`, `EnableExternalIdPConfigurationForDirectory`

**Likely false positives**

- Authorized changes to the AWS account's identity provider

**ATT&CK** attack.persistence, attack.credential-access, attack.defense-impairment, attack.t1556

- <https://docs.aws.amazon.com/singlesignon/latest/userguide/app-enablement.html>
- <https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html>
- <https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiamidentitycentersuccessortoawssinglesign-on.html>

### 🟠 high — AWS Identity Center Permission Set Definition Changed

`e70b4d19-8c53-4a26-9f84-1d5e6a7b8c92` · [`rules/aws/identity_center_permission_set_changed.yml`](../rules/aws/identity_center_permission_set_changed.yml) · 6 tests (3 firing)

> **Status: experimental.**

The definition of an IAM Identity Center permission set was created, altered or deleted -- an inline policy written, a managed policy attached, a permissions boundary changed. This edits what the permission set grants, so it silently changes the access of everyone who can already assume it, including through the SSO Elevator, without any new grant being requested or approved. Deliberately scoped to permission set *definitions* rather than account assignments. The SSO Elevator works by creating and deleting assignments and never touches a definition, so this rule needs no allowlist of automation roles to stay quiet -- and an allowlist that drifts is how a rule like this stops working without anyone noticing.

**Fires when** (`eventSource` is `sso.amazonaws.com` and `eventName` is one of `CreatePermissionSet`, `UpdatePermissionSet`, `DeletePermissionSet`, `PutInlinePolicyToPermissionSet`, `DeleteInlinePolicyFromPermissionSet`, `AttachManagedPolicyToPermissionSet`, `DetachManagedPolicyFromPermissionSet`, `AttachCustomerManagedPolicyReferenceToPermissionSet`, `DetachCustomerManagedPolicyReferenceFromPermissionSet`, `PutPermissionsBoundaryToPermissionSet`, `DeletePermissionsBoundaryFromPermissionSet`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform managing permission sets as code. These should be rare, tied to a reviewed change, and attributable to the CI role in userIdentity.sessionContext.sessionIssuer -- if they turn out to be frequent, narrow this on that field rather than lowering the level.

**ATT&CK** attack.persistence, attack.privilege_escalation, attack.t1098.003

- <https://docs.aws.amazon.com/singlesignon/latest/userguide/permissionsetsconcept.html>
- <https://github.com/fivexl/terraform-aws-sso-elevator>

### 🟠 high — AWS KMS Key Disabled Or Scheduled For Deletion

`1a6c8e42-3b57-4d90-ae21-5c7f9b0d2e34` · [`rules/aws/kms_key_disabled_or_scheduled_for_deletion.yml`](../rules/aws/kms_key_disabled_or_scheduled_for_deletion.yml) · 4 tests (2 firing)

> **Status: experimental.**

A customer managed KMS key was disabled or scheduled for deletion. Everything encrypted under that key becomes unreadable when the deletion completes, including data the owner of the key did not know about, so this is both a destructive action and a way to deny access to evidence. The pending window is the only chance to cancel. Security Hub control CloudWatch.7 (CIS AWS Foundations 3.7 / 4.7).

**Fires when** (`eventSource` is `kms.amazonaws.com` and `eventName` is one of `DisableKey`, `ScheduleKeyDeletion`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Decommissioning a key as part of a planned teardown. Should be reconcilable against a change record, and the deletion window makes that check possible.

**ATT&CK** attack.impact, attack.t1485

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-7>

### 🟠 high — AWS Root Account Used

`2c9e5f81-4b7a-4d62-8e13-9a0b1c2d3e4f` · [`rules/aws/root_account_activity.yml`](../rules/aws/root_account_activity.yml) · 4 tests (2 firing)

The root account performed an API call. Root should be used for nothing except the handful of tasks that require it, so any activity is worth a look, and console logins especially.

**Fires when** `userIdentity.type` is `Root` **and not** `eventType` is `AwsServiceEvent`

**Likely false positives**

- Account setup and billing tasks that genuinely require root.

**ATT&CK** attack.privilege_escalation, attack.t1078.004

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>

### 🟠 high — AWS Route 53 Resolver Query Logging Deleted

`7c2f9b40-3d85-4a17-b6e2-8f0a1b2c3d4e` · [`rules/aws/dns_query_logging_deleted.yml`](../rules/aws/dns_query_logging_deleted.yml) · 4 tests (2 firing)

> **Status: experimental.**

A Route 53 Resolver query log configuration was deleted or disassociated. This estate ships resolver query logs into the archive, so they are a live detection source rather than a dormant setting, and DNS is where command-and-control and exfiltration are most visible after the fact. Adapted from TrailAlerts (Apache-2.0).

**Fires when** (`eventSource` is `route53resolver.amazonaws.com` and `eventName` is one of `DeleteResolverQueryLogConfig`, `DisassociateResolverQueryLogConfig`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Decommissioning a VPC that had query logging attached.

**ATT&CK** attack.defense_evasion, attack.t1562.008

- <https://github.com/adanalvarez/TrailAlerts>

### 🟠 high — AWS Security Group Ingress Opened To The Internet

`8b5e7d03-9a26-4c41-b8f5-1e2d3a4b5c67` · [`rules/aws/security_group_opened_to_the_internet.yml`](../rules/aws/security_group_opened_to_the_internet.yml) · 5 tests (3 firing)

> **Status: experimental.**

An ingress rule was authorized from 0.0.0.0/0 or ::/0, opening a port to the whole internet. Security Hub control CloudWatch.10 (CIS 3.10 / 4.10) asks for an alarm on every security group change. That is deliberately narrowed here to the case that is actually dangerous: in an estate where security groups are managed by Terraform, alerting on all six change events would fire on routine infrastructure deploys and be muted within a fortnight, which is worse coverage than a rule people still read. The broader control is recorded as partially covered rather than quietly claimed.

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is `AuthorizeSecurityGroupIngress`) **and** (`requestParameters.ipPermissions.items.ipRanges.items.cidrIp` is `0.0.0.0/0` **or** `requestParameters.ipPermissions.items.ipv6Ranges.items.cidrIpv6` is `::/0`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- A deliberately public listener, typically in front of a load balancer. These should be few and known.

**ATT&CK** attack.initial_access, attack.t1190

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-10>

### 🟠 high — AWS SecurityHub Findings Evasion

`a607e1fe-74bf-4440-a3ec-b059b9103157` · [`rules/aws/securityhub_finding_evasion.yml`](../rules/aws/securityhub_finding_evasion.yml) · 2 tests (1 firing)

Detects the modification of the findings on SecurityHub.

**Fires when** `eventSource` is `securityhub.amazonaws.com` and `eventName` is one of `BatchUpdateFindings`, `DeleteInsight`, `UpdateFindings`, `UpdateInsight`

**Likely false positives**

- System or Network administrator behaviors
- DEV, UAT, SAT environment. You should apply this rule with PROD environment only.

**ATT&CK** attack.defense-impairment, attack.t1685

- <https://docs.aws.amazon.com/cli/latest/reference/securityhub/>

### 🟠 high — AWS Short Expiry Lifecycle Rule Applied To A Bucket

`0d5b8e93-4c17-42a6-b8f1-9e0a1b2c3d4f` · [`rules/aws/log_bucket_lifecycle_shortened.yml`](../rules/aws/log_bucket_lifecycle_shortened.yml) · 4 tests (2 firing)

> **Status: experimental.**

A lifecycle configuration was applied that expires objects within a week. Lifecycle expiry deletes logs on a schedule with no further API calls, so it destroys evidence quietly and in a way that looks like configuration rather than deletion. Applied to a log or archive bucket it is an anti-forensics step; this estate keeps six years of raw archive precisely so that is not possible by accident. Adapted from TrailAlerts (Apache-2.0), which matched an expiry of exactly one day against a nested object literal. Rewritten as a numeric comparison so any short window is caught, and because matching a nested object literal is fragile here -- see the array note in sigma-config.yml.

**Fires when** (`eventSource` is `s3.amazonaws.com` and `eventName` is `PutBucketLifecycleConfiguration`) **and** `requestParameters.lifecycleConfiguration.rules.expiration.days` is at most `7` **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- A genuinely short-lived scratch bucket. Worth confirming the bucket name is not one of the archive or detection buckets.

**ATT&CK** attack.defense_evasion, attack.t1485

- <https://github.com/adanalvarez/TrailAlerts>

### 🟠 high — AWS VPC Flow Logs Deleted

`b1d47f26-9c58-4e30-a7b9-2c4d5e6f7a80` · [`rules/aws/vpc_flow_logs_deleted.yml`](../rules/aws/vpc_flow_logs_deleted.yml) · 3 tests (1 firing)

> **Status: experimental.**

A VPC flow log configuration was deleted. Flow logs are this estate's only record of network movement inside a VPC, and they feed the detection plane through Filebeat, so deleting one removes the evidence for everything that happens on that network afterwards rather than any single action. Adapted from TrailAlerts (Apache-2.0).

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is `DeleteFlowLogs`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Decommissioning a VPC. The flow log deletion should be accompanied by the VPC deletion itself, which vpc_changed records.

**ATT&CK** attack.defense_evasion, attack.t1562.008

- <https://github.com/adanalvarez/TrailAlerts>

### 🟠 high — CloudTrail Logging Disabled

`7f8b1c42-9d3e-4a51-b6c7-1e2f3a4b5c6d` · [`rules/aws/cloudtrail_logging_disabled.yml`](../rules/aws/cloudtrail_logging_disabled.yml) · 4 tests (2 firing)

A CloudTrail trail was stopped, deleted, or reconfigured. This is the first thing an attacker with console access does, because it blinds every other rule in this ruleset.

**Fires when** `eventSource` is `cloudtrail.amazonaws.com` and `eventName` is one of `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`

**Likely false positives**

- Terraform or CloudFormation reconfiguring a trail during a planned change.

**ATT&CK** attack.defense_evasion, attack.t1562.008

- <https://attack.mitre.org/techniques/T1562/008/>

### 🟠 high — Modification or Deletion of an AWS RDS Cluster

`457cc9ac-d8e6-4d1d-8c0e-251d0f11a74c` · [`rules/aws/rds_dbcluster_actions.yml`](../rules/aws/rds_dbcluster_actions.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects modifications to an RDS cluster or its deletion, which may indicate potential data exfiltration attempts, unauthorized access, or exposure of sensitive information.

**Fires when** `eventSource` is `rds.amazonaws.com` and `eventName` is one of `ModifyDBCluster`, `DeleteDBCluster`

**Likely false positives**

- Verify if the modification or deletion was performed by an authorized administrator.
- Confirm if the modification or deletion was part of a planned change or maintenance activity.

**ATT&CK** attack.exfiltration, attack.t1020

- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html>
- <https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBCluster.html>
- <https://cloud.hacktricks.xyz/pentesting-cloud/aws-security/aws-privilege-escalation/aws-rds-privesc#rds-modifydbinstance>

### 🟠 high — Restore Public AWS RDS Instance

`c3f265c7-ff03-4056-8ab2-d486227b4599` · [`rules/aws/rds_public_db_restore.yml`](../rules/aws/rds_public_db_restore.yml) · 2 tests (1 firing)

> **Status: test.**

Detects the recovery of a new public database instance from a snapshot. It may be a part of data exfiltration.

**Fires when** `eventSource` is `rds.amazonaws.com` and `responseElements.publiclyAccessible` is `true` and `eventName` is `RestoreDBInstanceFromDBSnapshot`

**Likely false positives**

- Unknown

**ATT&CK** attack.exfiltration, attack.t1020

- <https://github.com/RhinoSecurityLabs/pacu/blob/866376cd711666c775bbfcde0524c817f2c5b181/pacu/modules/rds__explore_snapshots/main.py>

### 🟠 high — S3 Public Access Block Removed

`5a1d3c74-8e2b-4f19-a6d5-7b8c9d0e1f22` · [`rules/aws/s3_public_access_block_removed.yml`](../rules/aws/s3_public_access_block_removed.yml) · 3 tests (1 firing)

> **Status: experimental.**

A bucket's public access block was deleted, or its policy status changed. Every bucket in the log archive is created with a full public access block, so removing one is either a mistake or an exfiltration setup.

**Fires when** (`eventSource` is `s3.amazonaws.com` and `eventName` is one of `DeleteBucketPublicAccessBlock`, `PutPublicAccessBlock`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- A deliberate change to a bucket fronting a public website.

**ATT&CK** attack.exfiltration

### 🟠 high — SSO Elevator Grant With No Approver Recorded

`4f9c6a23-8e51-4d07-9b34-2a5b6c7d8e90` · [`rules/aws/sso_grant_without_approver.yml`](../rules/aws/sso_grant_without_approver.yml) · 3 tests (1 firing)

> **Status: experimental.**

An access grant went out with no approver recorded at all. Whatever produced it, the approval step did not happen, which is a weaker position than a self-approval: there is not even a name to ask about. Companion to sso_self_approved_grant. Both depend on approval_kind, computed in Vector because Sigma cannot compare two fields.

**Fires when** `feed` is `sso` and `approval_kind` is `none` and `operation_type` is `grant`

**Likely false positives**

- An elevator configuration that auto-approves a low-risk permission set. Worth confirming that is intended, and which sets it covers.

**ATT&CK** attack.privilege_escalation

- <https://github.com/fivexl/terraform-aws-sso-elevator>

### 🟡 medium — AWS EC2 Disable EBS Encryption

`16124c2d-e40b-4fcc-8f2c-5ab7870a2223` · [`rules/aws/ec2_disable_encryption.yml`](../rules/aws/ec2_disable_encryption.yml) · 2 tests (1 firing)

Identifies disabling of default Amazon Elastic Block Store (EBS) encryption in the current region. Disabling default encryption does not change the encryption status of your existing volumes.

**Fires when** `eventSource` is `ec2.amazonaws.com` and `eventName` is `DisableEbsEncryptionByDefault`

**Likely false positives**

- System Administrator Activities
- DEV, UAT, SAT environment. You should apply this rule with PROD account only.

**ATT&CK** attack.impact, attack.t1486, attack.t1565

- <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DisableEbsEncryptionByDefault.html>

### 🟡 medium — AWS EFS Fileshare Modified or Deleted

`25cb1ba1-8a19-4a23-a198-d252664c8cef` · [`rules/aws/efs_fileshare_modified_or_deleted.yml`](../rules/aws/efs_fileshare_modified_or_deleted.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when a EFS Fileshare is modified or deleted. You can't delete a file system that is in use. If the file system has any mount targets, the adversary must first delete them, so deletion of a mount will occur before deletion of a fileshare.

**Fires when** `eventSource` is `elasticfilesystem.amazonaws.com` and `eventName` is `DeleteFileSystem`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://docs.aws.amazon.com/efs/latest/ug/API_DeleteFileSystem.html>

### 🟡 medium — AWS EFS Fileshare Mount Modified or Deleted

`6a7ba45c-63d8-473e-9736-2eaabff79964` · [`rules/aws/efs_fileshare_mount_modified_or_deleted.yml`](../rules/aws/efs_fileshare_mount_modified_or_deleted.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when a EFS Fileshare Mount is modified or deleted. An adversary breaking any file system using the mount target that is being deleted, which might disrupt instances or applications using those mounts.

**Fires when** `eventSource` is `elasticfilesystem.amazonaws.com` and `eventName` is `DeleteMountTarget`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact, attack.t1485

- <https://docs.aws.amazon.com/efs/latest/ug/API_DeleteMountTarget.html>

### 🟡 medium — AWS Key Pair Import Activity

`92f84194-8d9a-4ee0-8699-c30bfac59780` · [`rules/aws/ec2_import_key_pair_activity.yml`](../rules/aws/ec2_import_key_pair_activity.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects the import of SSH key pairs into AWS EC2, which may indicate an attacker attempting to gain unauthorized access to instances. This activity could lead to initial access, persistence, or privilege escalation, potentially compromising sensitive data and operations.

**Fires when** `eventSource` is `ec2.amazonaws.com` and `eventName` is `ImportKeyPair`

**Likely false positives**

- Legitimate administrative actions by authorized users importing keys for valid purposes.
- Automated processes for infrastructure setup may trigger this alert.
- Verify the user identity, user agent, and source IP address to ensure they are expected.

**ATT&CK** attack.initial-access, attack.stealth, attack.t1078, attack.persistence, attack.privilege-escalation

- <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ImportKeyPair.html>

### 🟡 medium — AWS S3 Bucket Policy Or ACL Changed

`0c6d2f89-4b17-4e35-a8c9-3d5e6f7a8b90` · [`rules/aws/s3_bucket_policy_changed.yml`](../rules/aws/s3_bucket_policy_changed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A bucket policy, ACL or CORS configuration was written or deleted. These are the controls that decide who can read a bucket, and this estate's buckets hold claims and log data, so a change here is a change to the blast radius of everything stored in them. Security Hub control CloudWatch.8 (CIS 3.8 / 4.8). Complements s3_public_access_block_removed, which covers the account and bucket level public-access block rather than the policy itself.

**Fires when** (`eventSource` is `s3.amazonaws.com` and `eventName` is one of `PutBucketPolicy`, `DeleteBucketPolicy`, `PutBucketAcl`, `PutBucketCors`, `DeleteBucketCors`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform applying bucket policy as code.
- Log delivery services writing their own bucket policy on setup.

**ATT&CK** attack.collection, attack.exfiltration, attack.t1530

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-8>

### 🟡 medium — AWS S3 Bucket Versioning Disable

`a136ac98-b2bc-4189-a14d-f0d0388e57a7` · [`rules/aws/disable_bucket_versioning.yml`](../rules/aws/disable_bucket_versioning.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when S3 bucket versioning is disabled. Threat actors use this technique during AWS ransomware incidents prior to deleting S3 objects.

**Fires when** `eventSource` is `s3.amazonaws.com` and `eventName` is `PutBucketVersioning` and `requestParameters` contains `Suspended`

**Likely false positives**

- AWS administrator legitimately disabling bucket versioning

**ATT&CK** attack.impact, attack.t1490

- <https://invictus-ir.medium.com/ransomware-in-the-cloud-7f14805bbe82>

### 🟡 medium — AWS Snapshot Backup Exfiltration

`abae8fec-57bd-4f87-aff6-6e3db989843d` · [`rules/aws/snapshot_backup_exfiltration.yml`](../rules/aws/snapshot_backup_exfiltration.yml) · 2 tests (1 firing)

> **Status: test.**

Detects the modification of an EC2 snapshot's permissions to enable access from another account

**Fires when** `eventSource` is `ec2.amazonaws.com` and `eventName` is `ModifySnapshotAttribute`

**Likely false positives**

- Valid change to a snapshot's permissions

**ATT&CK** attack.exfiltration, attack.t1537

- <https://www.justice.gov/file/1080281/download>

### 🟡 medium — AWS Suspicious SAML Activity

`f43f5d2f-3f2a-4cc8-b1af-81fde7dbaf0e` · [`rules/aws/susp_saml_activity.yml`](../rules/aws/susp_saml_activity.yml) · 3 tests (2 firing)

> **Status: test.**

Identifies when suspicious SAML activity has occurred in AWS. An adversary could gain backdoor access via SAML.

**Fires when** (`eventSource` is `iam.amazonaws.com` and `eventName` is `UpdateSAMLProvider`) **or** (`eventSource` is `sts.amazonaws.com` and `eventName` is `AssumeRoleWithSAML`)

**Likely false positives**

- Automated processes that uses Terraform may lead to false positives.
- SAML Provider could be updated by a system administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- SAML Provider being updated from unfamiliar users should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.initial-access, attack.lateral-movement, attack.persistence, attack.privilege-escalation, attack.stealth, attack.t1078, attack.t1548, attack.t1550, attack.t1550.001

- <https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateSAMLProvider.html>
- <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html>

### 🟡 medium — LoadBalancer Security Group Modification

`7a4409fc-f8ca-45f6-8006-127d779eaad9` · [`rules/aws/cloudtrail_security_group_change_loadbalancer.yml`](../rules/aws/cloudtrail_security_group_change_loadbalancer.yml) · 2 tests (1 firing)

> **Status: test.**

Detects changes to the security groups associated with an Elastic Load Balancer (ELB) or Application Load Balancer (ALB). This can indicate that a misconfiguration allowing more traffic into the system than required, or could indicate that an attacker is attempting to enable new connections into a VPC or subnet controlled by the account.

**Fires when** `eventSource` is `elasticloadbalancing.amazonaws.com` and `eventName` is one of `ApplySecurityGroupsToLoadBalancer`, `SetSecurityGroups`

**Likely false positives**

- Repurposing of an ELB or ALB to serve a different or additional application
- Changes to security groups to allow for new services to be deployed

**ATT&CK** attack.initial-access, attack.t1190

- <https://www.gorillastack.com/blog/real-time-events/important-aws-cloudtrail-security-events-tracking/>

### 🟡 medium — New AWS Lambda Function URL Configuration Created

`ec541962-c05a-4420-b9ea-84de072d18f4` · [`rules/aws/lambda_function_url.yml`](../rules/aws/lambda_function_url.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects when a user creates a Lambda function URL configuration, which could be used to expose the function to the internet and potentially allow unauthorized access to the function's IAM role for AWS API calls. This could give an adversary access to the privileges associated with the Lambda service role that is attached to that function.

**Fires when** `eventSource` is `lambda.amazonaws.com` and `eventName` is `CreateFunctionUrlConfig`

**Likely false positives**

- Creating a Lambda function URL configuration may be performed by a system administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- Creating a Lambda function URL configuration from unfamiliar users should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.initial-access, attack.privilege-escalation

- <https://docs.aws.amazon.com/lambda/latest/dg/API_CreateFunctionUrlConfig.html>
- <https://cloud.hacktricks.xyz/pentesting-cloud/aws-security/aws-privilege-escalation/aws-lambda-privesc>
- <https://www.wiz.io/blog/how-to-set-secure-defaults-on-aws>

### 🟡 medium — RDS Database Security Group Modification

`14f3f1c8-02d5-43a2-a191-91ffb52d3015` · [`rules/aws/cloudtrail_security_group_change_rds.yml`](../rules/aws/cloudtrail_security_group_change_rds.yml) · 2 tests (1 firing)

> **Status: test.**

Detects changes to the security group entries for RDS databases. This can indicate that a misconfiguration has occurred which potentially exposes the database to the public internet, a wider audience within the VPC or that removal of valid rules has occurred which could impact the availability of the database to legitimate services and users.

**Fires when** `eventSource` is `rds.amazonaws.com` and `eventName` is one of `AuthorizeDBSecurityGroupIngress`, `CreateDBSecurityGroup`, `DeleteDBSecurityGroup`, `RevokeDBSecurityGroupIngress`

**Likely false positives**

- Creation of a new Database that needs new security group rules

**ATT&CK** attack.initial-access, attack.t1190

- <https://www.gorillastack.com/blog/real-time-events/important-aws-cloudtrail-security-events-tracking/>

### 🟡 medium — SES Identity Has Been Deleted

`20f754db-d025-4a8f-9d74-e0037e999a9a` · [`rules/aws/delete_identity.yml`](../rules/aws/delete_identity.yml) · 2 tests (1 firing)

> **Status: test.**

Detects an instance of an SES identity being deleted via the "DeleteIdentity" event. This may be an indicator of an adversary removing the account that carried out suspicious or malicious activities

**Fires when** `eventSource` is `ses.amazonaws.com` and `eventName` is `DeleteIdentity`

**Likely false positives**

- Unknown

**ATT&CK** attack.stealth, attack.t1070

- <https://unit42.paloaltonetworks.com/compromised-cloud-compute-credentials/>

### 🔵 low — AWS EKS Cluster Created or Deleted

`33d50d03-20ec-4b74-a74e-1e65a38af1c0` · [`rules/aws/eks_cluster_created_or_deleted.yml`](../rules/aws/eks_cluster_created_or_deleted.yml) · 2 tests (1 firing)

> **Status: test.**

Identifies when an EKS cluster is created or deleted.

**Fires when** `eventSource` is `eks.amazonaws.com` and `eventName` is one of `CreateCluster`, `DeleteCluster`

**Likely false positives**

- EKS Cluster being created or deleted may be performed by a system administrator.
- Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- EKS Cluster created or deleted from unfamiliar users should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.impact, attack.t1485

- <https://any-api.com/amazonaws_com/eks/docs/API_Description>

### 🔵 low — AWS ElastiCache Security Group Created

`4ae68615-866f-4304-b24b-ba048dfa5ca7` · [`rules/aws/elasticache_security_group_created.yml`](../rules/aws/elasticache_security_group_created.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when an ElastiCache security group has been created.

**Fires when** `eventSource` is `elasticache.amazonaws.com` and `eventName` is `CreateCacheSecurityGroup`

**Likely false positives**

- A ElastiCache security group may be created by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. Security group creations from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.persistence, attack.t1136, attack.t1136.003

- <https://github.com/elastic/detection-rules/blob/598f3d7e0a63221c0703ad9a0ea7e22e7bc5961e/rules/integrations/aws/persistence_elasticache_security_group_creation.toml>

### 🔵 low — AWS ElastiCache Security Group Modified or Deleted

`7c797da2-9cf2-4523-ba64-33b06339f0cc` · [`rules/aws/elasticache_security_group_modified_or_deleted.yml`](../rules/aws/elasticache_security_group_modified_or_deleted.yml) · 2 tests (1 firing)

> **Status: test.**

Identifies when an ElastiCache security group has been modified or deleted.

**Fires when** `eventSource` is `elasticache.amazonaws.com` and `eventName` is one of `DeleteCacheSecurityGroup`, `AuthorizeCacheSecurityGroupIngress`, `RevokeCacheSecurityGroupIngress`, `AuthorizeCacheSecurityGroupEgress`, `RevokeCacheSecurityGroupEgress`

**Likely false positives**

- A ElastiCache security group deletion may be done by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. Security Group deletions from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.impact, attack.t1531

- <https://github.com/elastic/detection-rules/blob/7d5efd68603f42be5e125b5a6a503b2ef3ac0f4e/rules/integrations/aws/impact_elasticache_security_group_modified_or_deleted.toml>

### 🔵 low — AWS Glue Development Endpoint Activity

`4990c2e3-f4b8-45e3-bc3c-30b14ff0ed26` · [`rules/aws/passed_role_to_glue_development_endpoint.yml`](../rules/aws/passed_role_to_glue_development_endpoint.yml) · 2 tests (1 firing)

> **Status: test.**

Detects possible suspicious glue development endpoint activity.

**Fires when** `eventSource` is `glue.amazonaws.com` and `eventName` is one of `CreateDevEndpoint`, `DeleteDevEndpoint`, `UpdateDevEndpoint`

**Likely false positives**

- Glue Development Endpoint Activity may be performed by a system administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.privilege-escalation

- <https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/>
- <https://docs.aws.amazon.com/glue/latest/webapi/API_CreateDevEndpoint.html>

### 🔵 low — AWS Network ACL Changed

`3c7a9e15-8b42-4d06-a97e-5f1c2d3e4a5b` · [`rules/aws/network_acl_changed.yml`](../rules/aws/network_acl_changed.yml) · 3 tests (1 firing)

> **Status: experimental.**

A network ACL or one of its entries was created, deleted or replaced. NACLs are the subnet-level allow/deny boundary, so a change here can expose a subnet that security groups were assumed to protect. Security Hub control CloudWatch.11. Deliberately low. Every alert-destination route currently includes the same Slack channel regardless of level, so severity does not yet change who is disturbed -- it only records intent. These are a record of who changed the network and when, not something to page on, and they are classified that way now so that they land correctly once routing distinguishes levels.

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is one of `CreateNetworkAcl`, `CreateNetworkAclEntry`, `DeleteNetworkAcl`, `DeleteNetworkAclEntry`, `ReplaceNetworkAclEntry`, `ReplaceNetworkAclAssociation`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform managing network infrastructure. Expected to be the bulk of this rule's volume; it earns its place as a record of who changed the network and when, not as a page.

**ATT&CK** attack.defense_evasion

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-11>

### 🔵 low — AWS Network Gateway Changed

`6a2e8c37-1d94-4b58-8e03-7c9a0b1d2e3f` · [`rules/aws/network_gateway_changed.yml`](../rules/aws/network_gateway_changed.yml) · 3 tests (1 firing)

> **Status: experimental.**

An internet or customer gateway was created, deleted, attached or detached. Attaching an internet gateway is the step that gives a previously private subnet a route off the network. Security Hub control CloudWatch.12. Deliberately low. Every alert-destination route currently includes the same Slack channel regardless of level, so severity does not yet change who is disturbed -- it only records intent. These are a record of who changed the network and when, not something to page on, and they are classified that way now so that they land correctly once routing distinguishes levels.

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is one of `CreateCustomerGateway`, `DeleteCustomerGateway`, `AttachInternetGateway`, `CreateInternetGateway`, `DeleteInternetGateway`, `DetachInternetGateway`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform managing network infrastructure. Expected to be the bulk of this rule's volume; it earns its place as a record of who changed the network and when, not as a page.

**ATT&CK** attack.defense_evasion

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-12>

### 🔵 low — AWS Route 53 Domain Transfer Lock Disabled

`3940b5f1-3f46-44aa-b746-ebe615b879e0` · [`rules/aws/route_53_domain_transferred_lock_disabled.yml`](../rules/aws/route_53_domain_transferred_lock_disabled.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when a transfer lock was removed from a Route 53 domain. It is recommended to refrain from performing this action unless intending to transfer the domain to a different registrar.

**Fires when** `eventSource` is `route53.amazonaws.com` and `eventName` is `DisableDomainTransferLock`

**Likely false positives**

- A domain transfer lock may be disabled by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. Activity from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.persistence, attack.privilege-escalation, attack.credential-access, attack.t1098

- <https://github.com/elastic/detection-rules/blob/c76a39796972ecde44cb1da6df47f1b6562c9770/rules/integrations/aws/persistence_route_53_domain_transfer_lock_disabled.toml>
- <https://docs.aws.amazon.com/Route53/latest/APIReference/API_Operations_Amazon_Route_53.html>
- <https://docs.aws.amazon.com/Route53/latest/APIReference/API_domains_DisableDomainTransferLock.html>

### 🔵 low — AWS Route 53 Domain Transferred to Another Account

`b056de1a-6e6e-4e40-a67e-97c9808cf41b` · [`rules/aws/route_53_domain_transferred_to_another_account.yml`](../rules/aws/route_53_domain_transferred_to_another_account.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when a request has been made to transfer a Route 53 domain to another AWS account.

**Fires when** `eventSource` is `route53.amazonaws.com` and `eventName` is `TransferDomainToAnotherAwsAccount`

**Likely false positives**

- A domain may be transferred to another AWS account by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. Domain transfers from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.persistence, attack.credential-access, attack.privilege-escalation, attack.t1098

- <https://github.com/elastic/detection-rules/blob/c76a39796972ecde44cb1da6df47f1b6562c9770/rules/integrations/aws/persistence_route_53_domain_transferred_to_another_account.toml>

### 🔵 low — AWS Route Table Changed

`9f4b1a68-7e25-4c93-b04d-8a1b2c3d4e5f` · [`rules/aws/route_table_changed.yml`](../rules/aws/route_table_changed.yml) · 3 tests (1 firing)

> **Status: experimental.**

A route or route table was created, replaced, deleted or disassociated. A single added route can send traffic to an attacker-controlled appliance while every security group and NACL stays exactly as reviewed. Security Hub control CloudWatch.13. Deliberately low. Every alert-destination route currently includes the same Slack channel regardless of level, so severity does not yet change who is disturbed -- it only records intent. These are a record of who changed the network and when, not something to page on, and they are classified that way now so that they land correctly once routing distinguishes levels.

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is one of `CreateRoute`, `CreateRouteTable`, `ReplaceRoute`, `ReplaceRouteTableAssociation`, `DeleteRouteTable`, `DeleteRoute`, `DisassociateRouteTable`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform managing network infrastructure. Expected to be the bulk of this rule's volume; it earns its place as a record of who changed the network and when, not as a page.

**ATT&CK** attack.defense_evasion

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-13>

### 🔵 low — AWS S3 Data Management Tampering

`78b3756a-7804-4ef7-8555-7b9024a02e2d` · [`rules/aws/s3_data_management_tampering.yml`](../rules/aws/s3_data_management_tampering.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when a user tampers with S3 data management in Amazon Web Services.

**Fires when** `eventSource` is `s3.amazonaws.com` and `eventName` is one of `PutBucketLogging`, `PutBucketWebsite`, `PutEncryptionConfiguration`, `PutLifecycleConfiguration`, `PutReplicationConfiguration`, `ReplicateObject`, `RestoreObject`

**Likely false positives**

- A S3 configuration change may be done by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. S3 configuration change from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.exfiltration, attack.t1537

- <https://github.com/elastic/detection-rules/pull/1145/files>
- <https://docs.aws.amazon.com/AmazonS3/latest/API/API_Operations.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLogging.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketWebsite.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketEncryption.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/setting-repl-config-perm-overview.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html>

### 🔵 low — AWS STS GetSessionToken Misuse

`b45ab1d2-712f-4f01-a751-df3826969807` · [`rules/aws/sts_getsessiontoken_misuse.yml`](../rules/aws/sts_getsessiontoken_misuse.yml) · 2 tests (1 firing)

> **Status: test.**

Identifies the suspicious use of GetSessionToken. Tokens could be created and used by attackers to move laterally and escalate privileges.

**Fires when** `eventSource` is `sts.amazonaws.com` and `eventName` is `GetSessionToken` and `userIdentity.type` is `IAMUser`

**Likely false positives**

- GetSessionToken may be done by a system or network administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment. GetSessionToken from unfamiliar users or hosts should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.lateral-movement, attack.privilege-escalation, attack.t1548, attack.t1550, attack.t1550.001

- <https://github.com/elastic/detection-rules/pull/1213>
- <https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html>

### 🔵 low — AWS VPC Changed

`5e9c3b74-2a86-4f10-9d27-6b8c9d0e1f2a` · [`rules/aws/vpc_changed.yml`](../rules/aws/vpc_changed.yml) · 3 tests (1 firing)

> **Status: experimental.**

A VPC or VPC peering connection was created, deleted or modified. Accepting a peering connection joins this network to another account's, which is a trust relationship that no firewall rule inside the VPC expresses. Security Hub control CloudWatch.14. Deliberately low. Every alert-destination route currently includes the same Slack channel regardless of level, so severity does not yet change who is disturbed -- it only records intent. These are a record of who changed the network and when, not something to page on, and they are classified that way now so that they land correctly once routing distinguishes levels.

**Fires when** (`eventSource` is `ec2.amazonaws.com` and `eventName` is one of `CreateVpc`, `DeleteVpc`, `ModifyVpcAttribute`, `AcceptVpcPeeringConnection`, `CreateVpcPeeringConnection`, `DeleteVpcPeeringConnection`, `RejectVpcPeeringConnection`) **and not** `errorCode` starts with `AccessDenied`

**Likely false positives**

- Terraform managing network infrastructure. Expected to be the bulk of this rule's volume; it earns its place as a record of who changed the network and when, not as a page.

**ATT&CK** attack.defense_evasion

- <https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-14>

---

## certmanager

### 🟠 high — cert-manager ACME Account Registration Failed

`25103f6a-02a5-4a62-b9fc-d356a76d08f6` · [`rules/certmanager/certmanager_acme_account_registration_failed.yml`](../rules/certmanager/certmanager_acme_account_registration_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

An ACME issuer could not register or verify its account with the CA. The issuer is not Ready, so every Certificate that references it stops issuing and renewing. Typical causes are a bad account key, an unreachable ACME server or a revoked account.

**Fires when** `level` is `error` and `msg` contains any of `failed to register an ACME account`, `failed to verify ACME account`, `failed to get ACME account`

**Likely false positives**

- A short outage of the ACME server while an issuer is created.

**ATT&CK** attack.impact, attack.t1499

### 🟠 high — cert-manager ACME Rate Limited

`942a5387-7b85-472a-95b6-718ab6e2ce30` · [`rules/certmanager/certmanager_acme_rate_limited.yml`](../rules/certmanager/certmanager_acme_rate_limited.yml) · 4 tests (2 firing)

> **Status: experimental.**

The ACME server refused a request because a rate limit was hit (too many certificates, failed validations or orders). Issuance and renewals for the affected names are blocked until the limit window passes, so certificates can expire unnoticed.

**Fires when** `level` is `error` and `err` contains any of `urn:ietf:params:acme:error:rateLimited`, `too many certificates already issued`, `too many failed authorizations`, `too many new orders`

**Likely false positives**

- A burst of test issuances against the production ACME endpoint.

**ATT&CK** attack.impact, attack.t1499

### 🟡 medium — cert-manager ACME Challenge Failed

`72ae330a-d36d-4707-8b01-72dd98a1fca0` · [`rules/certmanager/certmanager_acme_challenge_failed.yml`](../rules/certmanager/certmanager_acme_challenge_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

An ACME HTTP-01 or DNS-01 challenge failed on a hard error: the CA reported the name as unauthorized, could not connect, or could not resolve the domain. The certificate will not be issued or renewed until the cause (ingress, firewall, DNS) is fixed. Retried propagation checks are deliberately not matched.

**Fires when** `level` is `error` and `logger` contains `challenges` and `err` contains any of `urn:ietf:params:acme:error:unauthorized`, `urn:ietf:params:acme:error:connection`, `urn:ietf:params:acme:error:dns`, `connection refused`, `NXDOMAIN`

**Likely false positives**

- A temporary ingress or DNS outage during a deploy.

**ATT&CK** attack.impact, attack.t1499

### 🟡 medium — cert-manager Certificate Issuance Failed

`ac6649f1-cdeb-486c-9415-8f39a53d39f3` · [`rules/certmanager/certmanager_issuance_failed.yml`](../rules/certmanager/certmanager_issuance_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

cert-manager marked an Order or Certificate request as failed, or could not issue the certificate. The Certificate keeps its old secret until it expires, so an unnoticed failure becomes an outage at expiry.

**Fires when** `level` is `error` and `msg` contains any of `marking Order as failed`, `Failed to issue certificate`, `failed to issue certificate`, `Issuing certificate as Secret does not exist`

**Likely false positives**

- A deliberate Order deletion while replacing an issuer.

**ATT&CK** attack.impact, attack.t1499

### 🟡 medium — cert-manager Certificate Secret Not Usable

`0b8d79b2-210a-4ed5-ad2e-bff29bf79e7a` · [`rules/certmanager/certmanager_secret_not_usable.yml`](../rules/certmanager/certmanager_secret_not_usable.yml) · 4 tests (2 firing)

> **Status: experimental.**

cert-manager reports that the Secret behind a Certificate holds a private key or certificate that does not match, or cannot be used. The certificate will be re-issued, but a Secret that was overwritten by hand or by another tool can serve a wrong or broken certificate in the meantime.

**Fires when** `level` is `error` and `err` contains any of `secret is not usable`, `private key does not match`, `tls: private key does not match public key`

**Likely false positives**

- Someone restoring a Secret from a backup.

**ATT&CK** attack.impact, attack.t1499

---

## cloudflare

### 🟠 high — Cloudflare Access Application Or Policy Deleted

`9dfc6c12-9d82-44b0-be44-9d4b53c3a70e` · [`rules/cloudflare/access_app_or_policy_deleted.yml`](../rules/cloudflare/access_app_or_policy_deleted.yml) · 5 tests (2 firing)

> **Status: experimental.**

A Cloudflare Access application or policy was deleted. Access is the authentication layer in front of internal applications; deleting the application removes that layer entirely, and deleting a policy can leave an application reachable under a broader remaining policy. Either reads as removal of a control until someone confirms it was planned. As with every audit-feed rule here, resource.type is a list because Cloudflare does not publish the v1 enum.

**Fires when** `source` is `cloudflare` and `feed` is `audit` and `action.type` is `delete` and `action.result` is `true` and `resource.type` is one of `access_app`, `access_application`, `access_policy`, `access_reusable_policy`

**Likely false positives**

- Decommissioning an internal application, or consolidating per-app policies into a reusable one.

**ATT&CK** attack.defense_evasion, attack.t1562

- <https://developers.cloudflare.com/cloudflare-one/policies/access/>
- <https://developers.cloudflare.com/fundamentals/account/account-security/review-audit-logs/>

### 🟡 medium — Cloudflare API Token Created Or Rolled

`b84c8d54-6427-44b7-a421-fe2ae70ff684` · [`rules/cloudflare/api_token_created_or_rolled.yml`](../rules/cloudflare/api_token_created_or_rolled.yml) · 5 tests (2 firing)

> **Status: experimental.**

An API token was created, or its secret was rolled. A token is a standing, MFA-free credential with whatever scope it was given, and a new or re-issued secret is the usual way persistence is kept on a Cloudflare account after an interactive session is lost. Cloudflare does not publish an enum for the v1 audit log's resource.type and action.type, so both are lists of the spellings in use; extend them from a real record rather than loosening the match.

**Fires when** `source` is `cloudflare` and `feed` is `audit` and `action.result` is `true` and `action.type` is one of `create`, `roll`, `rotate` and `resource.type` is one of `api_token`, `account_api_token`, `user_api_token`

**Likely false positives**

- A CI system or Terraform rotating its own token on schedule.
- An engineer creating a scoped token for a new integration.

**ATT&CK** attack.persistence, attack.t1098.001

- <https://developers.cloudflare.com/fundamentals/account/account-security/review-audit-logs/>
- <https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>

---

## dns

### 🟡 medium — DNS Query With An Overlong Label

`3f7b21c8-9d4e-4a63-b115-2c6e8f90a4d7` · [`rules/dns/dns_long_label_query.yml`](../rules/dns/dns_long_label_query.yml) · 10 tests (2 firing)

> **Status: experimental.**

A single DNS label of 40 or more characters from the alphabet base32 and base64 use. Names are not normally built that way: a label is a hostname fragment, and the long ones that do occur are machine-generated. This is the per-record shadow of DNS tunnelling. The real signal is volume -- one host emitting thousands of such queries to one parent domain -- and this engine is stateless and single-event, so that rule cannot be written here. What this catches is the shape of one carrier record, which is enough to point an investigation at a source address worth counting in Athena.

**Fires when** `query_name` matches the regular expression `^[A-Za-z0-9+/=_-]{40,}\.` **and not** `query_name` contains `.amazonaws.com`

**Likely false positives**

- Content delivery and anti-virus vendors encode cache keys and file hashes into hostnames, so a steady low rate against one vendor domain is normal. Check the parent domain before treating a hit as exfiltration.
- Some SaaS products use long per-tenant subdomains. These are stable over time, where tunnelling labels are unique per query.

**ATT&CK** attack.exfiltration, attack.t1048.003

### 🟡 medium — Host Resolving A Public DNS Or DoH Resolver

`8c05e6a2-71bd-4f38-9e47-5a3d2b8c1f60` · [`rules/dns/dns_public_resolver_lookup.yml`](../rules/dns/dns_public_resolver_lookup.yml) · 7 tests (3 firing)

> **Status: experimental.**

Something inside the VPC asked internal DNS for the address of a public resolver -- Google, Cloudflare, Quad9 or OpenDNS, including their DNS-over-HTTPS endpoints. Workloads have no reason to look these up. Resolution is handed to them by DHCP, and a process going out of its way to find a different resolver is usually about to stop using the one that is logged. That is the point: this query is visible, and everything the host resolves afterwards may not be. It is a precursor rather than a compromise, which is why it is medium and not high. A hit is worth pairing with the flow logs for the same source address.

**Fires when** `query_name` is one of `dns.google.`, `dns.google.com.`, `cloudflare-dns.com.`, `one.one.one.one.`, `dns.quad9.net.`, `dns9.quad9.net.`, `doh.opendns.com.`, `dns.nextdns.io.`, `mozilla.cloudflare-dns.com.`, `security.cloudflare-dns.com.`, `family.cloudflare-dns.com.`

**Likely false positives**

- A container image whose base layer ships a resolver health check. Confirm by whether the same source address queries on a fixed interval.
- Security tooling that deliberately tests external resolution. If that is running here, add its source address as a filter rather than dropping the rule.

**ATT&CK** attack.command_and_control, attack.t1572, attack.defense_evasion

---

## entra

### 🟠 high — Entra Device Registration Policy Changed

`9494bff8-959f-4440-bbce-fb87a208d517` · [`rules/entra/device_registration_policy_changed.yml`](../rules/entra/device_registration_policy_changed.yml) · 2 tests (1 firing)

> **Status: experimental.**

The device registration policy was changed. It decides who may register or join devices, and a device is a way past device-based Conditional Access.

**Fires when** `source` is `entra` and `feed` is `audits` and `category` is `Policy` and `activityDisplayName` is `Set device registration policies`

**Likely false positives**

- Planned tenant configuration.

**ATT&CK** attack.persistence, attack.t1098

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_ad_device_registration_policy_changes.yml>

### 🟠 high — Entra Discovery Using AzureHound

`35b781cc-1a08-4a5a-80af-42fd7c315c6b` · [`rules/entra/azurehound_discovery.yml`](../rules/entra/azurehound_discovery.yml) · 2 tests (1 firing)

> **Status: experimental.**

A successful sign-in whose user agent contains azurehound. AzureHound enumerates an Entra tenant and its Azure resources to map attack paths; its default user agent is its name.

**Fires when** `source` is `entra` and `feed` is `signins` and `userAgent` contains `azurehound` and `status.errorCode` is `0`

**Likely false positives**

- Authorised red-team or BloodHound Enterprise collection.

**ATT&CK** attack.discovery, attack.t1087.004

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_ad_azurehound_discovery.yml>

### 🟠 high — Entra Global Administrator Elevated Access To Azure Resources

`ca9bf243-465e-494a-9e54-bf9fc239057d` · [`rules/entra/azure_access_elevated.yml`](../rules/entra/azure_access_elevated.yml) · 2 tests (1 firing)

> **Status: experimental.**

A user elevated their access to User Access Administrator for all Azure resources in the tenant. That grants control over every subscription, and legitimate use is rare.

**Fires when** `source` is `entra` and `feed` is `audits` and `category` is `AzureRBACRoleManagementElevateAccess` and `activityDisplayName` is `User has elevated their access to User Access Administrator for their Azure Resources`

**Likely false positives**

- Break-glass use.

**ATT&CK** attack.privilege_escalation, attack.t1548

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_subscription_permissions_elevation_via_auditlogs.yml>

### 🟠 high — Entra Risky Sign-In Succeeded

`a5d9b8c1-3e47-4f62-8b10-2c6d7e8f9a01` · [`rules/entra/risky_signin_succeeded.yml`](../rules/entra/risky_signin_succeeded.yml) · 3 tests (1 firing)

> **Status: experimental.**

A sign-in that Identity Protection marked at risk or confirmed compromised nonetheless succeeded (riskState atRisk or confirmedCompromised, error code 0). The compensating controls did not stop it; someone should look at the account now.

**Fires when** `source` is `entra` and `feed` is `signins` and `riskState` is one of `atRisk`, `confirmedCompromised` and `status.errorCode` is `0`

**Likely false positives**

- A user who passed a risk-based MFA prompt and whose risk is not yet remediated.

**ATT&CK** attack.initial_access, attack.t1078

- <https://learn.microsoft.com/graph/api/resources/signin>

### 🟠 high — Entra User Risk And MFA Registration Policy Updated

`d4c7758e-9417-4f2e-9109-6125d66dabef` · [`rules/entra/risk_mfa_registration_policy_updated.yml`](../rules/entra/risk_mfa_registration_policy_updated.yml) · 2 tests (1 firing)

> **Status: experimental.**

The Identity Protection user-risk and MFA registration policy was updated; loosening it removes the controls that react to risky sign-ins.

**Fires when** `source` is `entra` and `feed` is `audits` and `loggedByService` is `AAD Management UX` and `category` is `Policy` and `activityDisplayName` is `Update User Risk and MFA Registration Policy`

**Likely false positives**

- Planned tuning.

**ATT&CK** attack.defense_evasion, attack.t1562

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_update_risk_and_mfa_registration_policy.yml>

### 🟡 medium — Entra Account Locked Out

`2b7d6fc0-71ac-4cf7-8ed1-b5788ee5257a` · [`rules/entra/account_lockout.yml`](../rules/entra/account_lockout.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in was refused because the account is locked (AADSTS50053), by Smart Lockout after repeated bad passwords. Lockout is what a password spray or brute force against one account looks like from the defender's side.

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is `50053`

**Likely false positives**

- A user who forgot their password and kept trying.

**ATT&CK** attack.credential_access, attack.t1110

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_account_lockout.yml>

### 🟡 medium — Entra Application Deleted

`410d2a41-1e6d-452f-85e5-abdd8257a823` · [`rules/entra/application_deleted.yml`](../rules/entra/application_deleted.yml) · 2 tests (1 firing)

> **Status: experimental.**

An application (or administrative unit) was deleted or hard-deleted.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is one of `Delete application`, `Hard Delete application`, `Delete administrative unit`

**Likely false positives**

- Routine app clean-up.

**ATT&CK** attack.defense_evasion, attack.t1578

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_application_deleted.yml>

### 🟡 medium — Entra BitLocker Key Read

`a0413867-daf3-43dd-9245-734b3a787942` · [`rules/entra/bitlocker_key_read.yml`](../rules/entra/bitlocker_key_read.yml) · 2 tests (1 firing)

> **Status: experimental.**

A BitLocker recovery key was read from Entra. A recovery key unlocks a disk, so reads should be rare and attributable.

**Fires when** `source` is `entra` and `feed` is `audits` and `category` is `KeyManagement` and `activityDisplayName` is `Read BitLocker key`

**Likely false positives**

- Help desk recovering a locked laptop.

**ATT&CK** attack.credential_access, attack.t1552

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_ad_bitlocker_key_retrieval.yml>

### 🟡 medium — Entra Device No Longer Managed Or Compliant

`542b9912-c01f-4e3f-89a8-014c48cdca7d` · [`rules/entra/device_no_longer_managed.yml`](../rules/entra/device_no_longer_managed.yml) · 2 tests (1 firing)

> **Status: experimental.**

A device stopped being managed or compliant, which can quietly take it out of the scope of Conditional Access.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is one of `Device no longer compliant`, `Device no longer managed`

**Likely false positives**

- Devices being retired or re-enrolled.

**ATT&CK** attack.defense_evasion, attack.t1562

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_device_no_longer_managed_or_compliant.yml>

### 🟡 medium — Entra Domain Federation Settings Modified

`352a54e1-74ba-4929-9d47-8193d67aba1e` · [`rules/entra/federation_settings_modified.yml`](../rules/entra/federation_settings_modified.yml) · 2 tests (1 firing)

> **Status: experimental.**

Federation settings on a domain were set. Pointing a domain at an attacker-controlled identity provider lets them mint tokens for any user of that domain.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is `Set federation settings on domain`

**Likely false positives**

- Planned federation changes.

**ATT&CK** attack.persistence, attack.t1484.002

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_federation_modified.yml>

### 🟡 medium — Entra Member Added To Directory Role

`e2f3a4b5-6c7d-4e8f-9a0b-1c2d3e4f5a66` · [`rules/entra/role_member_added.yml`](../rules/entra/role_member_added.yml) · 2 tests (1 firing)

> **Status: experimental.**

A member (permanent or eligible) was added to a directory role. Role grants are the shortest route to control of a tenant. The role itself sits in targetResources, which this engine cannot match element-wise, so triage reads the role from the alert's record.

**Fires when** `source` is `entra` and `feed` is `audits` and `category` is `RoleManagement` and `activityDisplayName` is one of `Add member to role`, `Add eligible member to role`

**Likely false positives**

- Every planned role assignment.

**ATT&CK** attack.privilege_escalation, attack.t1098.003

- <https://learn.microsoft.com/graph/api/resources/directoryaudit>

### 🟡 medium — Entra Multifactor Authentication Interrupted

`5496ff55-42ec-4369-81cb-00f417029e25` · [`rules/entra/mfa_interrupted.yml`](../rules/entra/mfa_interrupted.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in stopped at the second factor: strong authentication required (AADSTS50074) or failed during the strong authentication request (AADSTS500121). A correct password followed by a failed or abandoned prompt is the signature of MFA fatigue and of stolen credentials meeting a second factor.

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is one of `50074`, `500121`

**Likely false positives**

- A user ignoring or fumbling a prompt.

**ATT&CK** attack.credential_access, attack.t1621

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_mfa_interrupted.yml>

### 🟡 medium — Entra Owner Removed From Application Or Service Principal

`636e30d5-3736-42ea-96b1-e6e2f8429fd6` · [`rules/entra/app_owner_removed.yml`](../rules/entra/app_owner_removed.yml) · 2 tests (1 firing)

> **Status: experimental.**

An owner was removed from an application or service principal.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is one of `Remove owner from service principal`, `Remove owner from application`

**Likely false positives**

- Ownership hand-over.

**ATT&CK** attack.persistence, attack.t1098

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_owner_removed_from_application_or_service_principal.yml>

### 🟡 medium — Entra Service Principal Created

`0ddcff6d-d262-40b0-804b-80eb592de8e3` · [`rules/entra/service_principal_created.yml`](../rules/entra/service_principal_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

A service principal was added. A new service principal is a new non-human identity, and a common persistence mechanism.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is `Add service principal`

**Likely false positives**

- Every enterprise application consent creates one.

**ATT&CK** attack.persistence, attack.t1136.003

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_service_principal_created.yml>

### 🟡 medium — Entra Service Principal Removed

`448fd1ea-2116-4c62-9cde-a92d120e0f08` · [`rules/entra/service_principal_removed.yml`](../rules/entra/service_principal_removed.yml) · 2 tests (1 firing)

> **Status: experimental.**

A service principal was removed.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is `Remove service principal`

**Likely false positives**

- Application clean-up.

**ATT&CK** attack.defense_evasion, attack.t1070

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_service_principal_removed.yml>

### 🟡 medium — Entra Sign-In Blocked By Conditional Access

`b4a6d707-9430-4f5f-af68-0337f52d5c42` · [`rules/entra/conditional_access_block.yml`](../rules/entra/conditional_access_block.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in was blocked because a Conditional Access policy was not satisfied (AADSTS53003). The control worked; the interest is who is knocking, from where. SigmaHQ rates one variant high; medium here because a block is the policy doing its job.

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is `53003`

**Likely false positives**

- Users on an unmanaged device or outside an allowed location.

**ATT&CK** attack.initial_access, attack.t1078

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_user_login_blocked_by_conditional_access.yml>
- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_conditional_access_failure.yml>

### 🟡 medium — Entra Sign-In Failure (Invalid Password)

`c0e7a1d2-5b38-4a94-9f16-7d8e9f0a1b22` · [`rules/entra/signin_failure.yml`](../rules/entra/signin_failure.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in failed with an invalid username or password (AADSTS50126). Entra is the front door to everything federated behind it, so credential failures here are the precursor to the rest. Deliberately medium: one mistyped password is not an incident, and this earns its keep by volume and correlation.

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is `50126`

**Likely false positives**

- A user mistyping a password, which is why this is not high.

**ATT&CK** attack.credential_access, attack.t1110

- <https://learn.microsoft.com/entra/identity-platform/reference-error-codes>

### 🟡 medium — Entra Sign-In To A Disabled Account

`4afac85c-224a-4dd7-b1af-8da40e1c60bd` · [`rules/entra/account_disabled_or_blocked.yml`](../rules/entra/account_disabled_or_blocked.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in was attempted against a disabled account (AADSTS50057). Merges the SigmaHQ 'Account Disabled or Blocked for Sign in Attempts' and 'Login to Disabled Account' rules, which differ only in how they spell the failure text.

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is `50057`

**Likely false positives**

- A departed employee's devices still retrying; a user returning from leave before re-enablement.

**ATT&CK** attack.initial_access, attack.t1078

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_login_to_disabled_account.yml>
- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_blocked_account_attempt.yml>

### 🟡 medium — Entra Strong Authentication Disabled

`7ea78478-a4f9-42a6-9dcd-f861816122bf` · [`rules/entra/mfa_disabled.yml`](../rules/entra/mfa_disabled.yml) · 2 tests (1 firing)

> **Status: experimental.**

Strong (multi-factor) authentication was disabled for a user, and it succeeded. Disabling MFA is how an attacker with a password makes the account usable.

**Fires when** `source` is `entra` and `feed` is `audits` and `activityDisplayName` is `Disable Strong Authentication` and `result` is `success`

**Likely false positives**

- An admin resetting a user's MFA after a lost phone.

**ATT&CK** attack.credential_access, attack.t1556.006

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_mfa_disabled.yml>

### 🟡 medium — Entra Unusual Authentication Interruption

`8366030e-7216-476b-9927-271d79f13cf3` · [`rules/entra/unusual_authentication_interruption.yml`](../rules/entra/unusual_authentication_interruption.yml) · 2 tests (1 firing)

> **Status: experimental.**

A sign-in was interrupted by a device or external security challenge: device authentication required (AADSTS50097), device authentication failed (AADSTS50155) or an external security challenge not satisfied (AADSTS50158).

**Fires when** `source` is `entra` and `feed` is `signins` and `status.errorCode` is one of `50097`, `50155`, `50158`

**Likely false positives**

- Unregistered devices; an external MFA provider timing out.

**ATT&CK** attack.credential_access

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_unusual_authentication_interruption.yml>

### 🟡 medium — Entra User Registered Security Info

`4d78a000-ab52-4564-88a5-7ab5242b20c7` · [`rules/entra/security_info_registered.yml`](../rules/entra/security_info_registered.yml) · 2 tests (1 firing)

> **Status: experimental.**

A user registered a new authentication method. An attacker who has a password registers their own phone to keep the account.

**Fires when** `source` is `entra` and `feed` is `audits` and `loggedByService` is `Authentication Methods` and `category` is `UserManagement` and `activityDisplayName` is `User registered security info`

**Likely false positives**

- Onboarding and phone changes.

**ATT&CK** attack.persistence, attack.t1098.005

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_change_to_authentication_method.yml>

---

## falco

### 🟠 high — Falco Critical Alert

`74d06b65-2656-4d81-87e8-88d1cfa11d65` · [`rules/falco/falco_critical_alert.yml`](../rules/falco/falco_critical_alert.yml) · 3 tests (1 firing)

> **Status: experimental.**

A Falco rule at priority Critical, Alert or Emergency fired: the runtime sensor saw something it treats as a likely compromise, such as a binary dropped and executed in a container. Read output for the process, container and pod.

**Fires when** `priority` is one of `Emergency`, `Alert`, `Critical`

**Likely false positives**

- A Falco rule that is too broad for this cluster; tune it in Falco, not here.

**ATT&CK** attack.execution

### 🟡 medium — Falco Error or Warning Alert

`3d4a59bc-d666-4a7c-9d1b-0b87760254ba` · [`rules/falco/falco_error_or_warning_alert.yml`](../rules/falco/falco_error_or_warning_alert.yml) · 4 tests (2 firing)

> **Status: experimental.**

A Falco rule at priority Error or Warning fired, for example a write below /etc or a sensitive file such as /etc/shadow read by an untrusted program. Read output for the file, process and pod.

**Fires when** `priority` is one of `Error`, `Warning`

**Likely false positives**

- Package managers and configuration tools in containers that legitimately touch /etc.

**ATT&CK** attack.persistence, attack.credential_access

### 🟡 medium — Falco Terminal Shell in Container

`122da2d1-8f2a-4d77-b3d7-766c75a4e54a` · [`rules/falco/falco_terminal_shell.yml`](../rules/falco/falco_terminal_shell.yml) · 2 tests (1 firing)

> **Status: experimental.**

Someone opened an interactive shell with a terminal inside a container (kubectl exec -it, docker exec -it). Production containers rarely need one; match it with a k8s_pod_exec alert from the API audit log for who did it.

**Fires when** `rule` is `Terminal shell in container`

**Likely false positives**

- An administrator debugging a pod.

**ATT&CK** attack.execution, attack.t1059

### 🔵 low — Falco Notice Alert

`127e58b9-edfa-43ba-9a3d-0379a2c3ec9b` · [`rules/falco/falco_notice_alert.yml`](../rules/falco/falco_notice_alert.yml) · 3 tests (1 firing)

> **Status: experimental.**

A Falco rule at priority Notice fired, such as an unexpected connection to the Kubernetes API server from a container. Low on its own; useful next to other alerts for the same pod.

**Fires when** `priority` is `Notice` **and not** `rule` is `Terminal shell in container`

**Likely false positives**

- Operators and controllers that talk to the API server from a container.

**ATT&CK** attack.discovery

---

## findings

### 🔴 critical — GuardDuty Instance Credential Exfiltration

`0d4a7c1e-62b3-4f58-9e07-5a1c3b8d2f10` · [`rules/findings/guardduty_credential_exfiltration.yml`](../rules/findings/guardduty_credential_exfiltration.yml) · 4 tests (2 firing)

> **Status: experimental.**

GuardDuty found temporary credentials issued to an EC2 instance role being used from somewhere else (outside AWS, or from another AWS account). That is what a stolen instance-role credential looks like in use.

**Fires when** `source` is `findings` and `feed` is `guardduty` and `detail.type` contains `InstanceCredentialExfiltration`

**Likely false positives**

- An instance role deliberately used from a corporate network or a partner account that GuardDuty does not know; add it to the trusted IP list.

**ATT&CK** attack.credential_access, attack.t1552.005

- <https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html>

### 🟠 high — GuardDuty Backdoor Or Trojan Finding

`b3c8e5f2-94d1-47a6-a2e8-6f7081920a32` · [`rules/findings/guardduty_backdoor_or_trojan.yml`](../rules/findings/guardduty_backdoor_or_trojan.yml) · 4 tests (2 firing)

> **Status: experimental.**

GuardDuty classified an EC2 instance, container or runtime as running a backdoor or trojan: command-and-control traffic, a malicious DNS lookup from malware, or a known trojan family. The host should be treated as compromised.

**Fires when** `source` is `findings` and `feed` is `guardduty` and `detail.type` starts with any of `Backdoor:`, `Trojan:`

**Likely false positives**

- A security testing instance running a command-and-control framework on purpose.

**ATT&CK** attack.command_and_control, attack.t1071

- <https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html>

### 🟠 high — GuardDuty Cryptocurrency Activity

`7e2b9d34-1a5c-4c6f-8b90-3d4e5f6a7b21` · [`rules/findings/guardduty_cryptocurrency_activity.yml`](../rules/findings/guardduty_cryptocurrency_activity.yml) · 4 tests (2 firing)

> **Status: experimental.**

GuardDuty found an instance, container or IAM entity talking to cryptocurrency-related infrastructure (mining pools, mining domains, or Bitcoin-related IPs). Crypto-mining is the most common thing an attacker does with a compromised AWS account or host.

**Fires when** `source` is `findings` and `feed` is `guardduty` and `detail.type` starts with any of `CryptoCurrency:`, `Impact:EC2/BitcoinDomainRequest`, `Impact:EC2/MaliciousDomainRequest.Reputation`

**Likely false positives**

- A workload that is meant to run blockchain software.

**ATT&CK** attack.impact, attack.t1496

- <https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html>

### 🟠 high — GuardDuty S3 Exfiltration Or Destruction Finding

`c4d9f603-a5e2-48b7-b3f9-708192a3b143` · [`rules/findings/guardduty_s3_exfiltration_or_impact.yml`](../rules/findings/guardduty_s3_exfiltration_or_impact.yml) · 4 tests (2 firing)

> **Status: experimental.**

GuardDuty raised an S3 finding in the Exfiltration or Impact families: data pulled out of a bucket by an anomalous caller, or objects deleted or encrypted in bulk. These are the findings that mean data has already left or been destroyed.

**Fires when** `source` is `findings` and `feed` is `guardduty` and `detail.type` starts with any of `Exfiltration:S3/`, `Impact:S3/`

**Likely false positives**

- A legitimate bulk migration or clean-up job run by a principal GuardDuty has not seen before.

**ATT&CK** attack.exfiltration, attack.t1537, attack.impact

- <https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html>

### 🟠 high — Security Hub Critical Finding

`d5eaa714-b6f3-49c8-84a0-8192a3b4c254` · [`rules/findings/securityhub_critical_finding.yml`](../rules/findings/securityhub_critical_finding.yml) · 4 tests (1 firing)

> **Status: experimental.**

Security Hub holds a new, active finding with CRITICAL severity from a product other than GuardDuty (Inspector, Macie, Config rules, a security standard control, or a third-party integration). GuardDuty findings are matched by their own rules on the guardduty feed, so they are left out here to avoid alerting twice.

**Fires when** (`source` is `findings` and `feed` is `securityhub` and `detail.Severity.Label` is `CRITICAL` and `detail.RecordState` is `ACTIVE` and `detail.Workflow.Status` is `NEW`) **and not** `detail.ProductName` is `GuardDuty`

**Likely false positives**

- A control finding on a resource that is an accepted exception; suppress it in Security Hub so its workflow status leaves NEW.

**ATT&CK** attack.initial_access

- <https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html>

---

## gatekeeper

### 🟡 medium — Gatekeeper Audit Found a Privileged Workload

`39c7501b-1e0d-47d0-87ba-31222eecaed5` · [`rules/gatekeeper/gatekeeper_audit_privileged_workload.yml`](../rules/gatekeeper/gatekeeper_audit_privileged_workload.yml) · 4 tests (2 firing)

> **Status: experimental.**

The Gatekeeper audit found an existing object that breaks a privilege constraint: a privileged container, host namespaces, host paths, host ports, added capabilities or privilege escalation. It is already running, so admission did not stop it (created before the constraint, or the constraint is in dryrun).

**Fires when** `event_type` is `violation_audited` and `constraint_kind` is one of `K8sPSPPrivilegedContainer`, `K8sPSPHostNamespace`, `K8sPSPHostFilesystem`, `K8sPSPHostNetworkingPorts`, `K8sPSPCapabilities`, `K8sPSPAllowPrivilegeEscalationContainer`

**Likely false positives**

- System DaemonSets (CNI, storage, log shippers) that need host access by design; exempt them in the constraint.

**ATT&CK** attack.privilege_escalation, attack.t1611

### 🔵 low — Gatekeeper Denied an Admission Request

`57b0cc9c-957c-41b2-840e-4c94401b3ff3` · [`rules/gatekeeper/gatekeeper_admission_denied.yml`](../rules/gatekeeper/gatekeeper_admission_denied.yml) · 4 tests (2 firing)

> **Status: experimental.**

OPA Gatekeeper refused to create or change an object because it broke a constraint. Usually a deployment that needs fixing; repeated denials from one request_username for privileged or host-access constraints are someone probing policy.

**Fires when** `event_type` is `violation` and `constraint_action` is `deny`

**Likely false positives**

- A CI pipeline deploying a manifest that does not meet policy yet.

**ATT&CK** attack.defense_evasion

---

## gcp

### 🔴 critical — GCP IAM Policy Granted To allUsers

`6f0c3d28-7b94-4e15-a3c6-8d9e0f1a2b3c` · [`rules/gcp/iam_policy_opened_to_public.yml`](../rules/gcp/iam_policy_opened_to_public.yml) · 3 tests (1 firing)

> **Status: experimental.**

An IAM policy was set with a binding to allUsers or allAuthenticatedUsers, which makes the resource reachable by anyone on the internet, or by anyone with any Google account. This is the single most common cause of a public bucket.

**Fires when** (`source` is `gcp` and `protoPayload.methodName` contains `SetIamPolicy`) **and** `protoPayload.request.policy.bindings.members` contains any of `allUsers`, `allAuthenticatedUsers`

**Likely false positives**

- A resource intended to be public, which should be rare enough to confirm.

**ATT&CK** attack.exfiltration

- <https://cloud.google.com/iam/docs/overview>

### 🟠 high — GCP Service Account Key Created

`1e6a8b93-4c25-4d78-9f01-5a6b7c8d9e0f` · [`rules/gcp/service_account_key_created.yml`](../rules/gcp/service_account_key_created.yml) · 3 tests (1 firing)

> **Status: experimental.**

A user-managed service account key was created. These are long-lived credentials that leave the perimeter in files and rarely get rotated, which is why Google's own guidance is to avoid them entirely in favour of workload identity federation.

**Fires when** `source` is `gcp` and `protoPayload.methodName` is `google.iam.admin.v1.CreateServiceAccountKey`

**Likely false positives**

- A documented break-glass credential.

**ATT&CK** attack.persistence, attack.credential_access

- <https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys>

### 🔵 low — Google Cloud Storage Buckets Enumeration

`e2feb918-4e77-4608-9697-990a1aaf74c3` · [`rules/gcp/gcp_bucket_enumeration.yml`](../rules/gcp/gcp_bucket_enumeration.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when storage bucket is enumerated in Google Cloud.

**Fires when** `gcp.audit.method_name` is one of `storage.buckets.list`, `storage.buckets.listChannels`

**Likely false positives**

- Storage Buckets being enumerated may be performed by a system administrator. Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- Storage Buckets enumerated from unfamiliar users should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.discovery

- <https://cloud.google.com/storage/docs/json_api/v1/buckets>

---

## github

### 🔴 critical — GitHub Repository Made Public

`9b4e7a13-6c25-4d80-91f3-2a3b4c5d6e70` · [`rules/github/repo_made_public.yml`](../rules/github/repo_made_public.yml) · 4 tests (1 firing)

A private repository was made public, or created public. In an org whose repositories are private by default this is either a mistake that needs reverting within minutes or a deliberate exfiltration.

**Fires when** `action` is one of `repo.access`, `repo.create` **and** `visibility` is `public`

**Likely false positives**

- An intentionally open-sourced repository.

**ATT&CK** attack.exfiltration

- <https://docs.github.com/en/organizations/keeping-your-organization-secure>

### 🟠 high — GitHub Branch Protection Weakened

`3d7f2b58-1a94-4e63-8c05-6d7e8f9a0b13` · [`rules/github/branch_protection_removed.yml`](../rules/github/branch_protection_removed.yml) · 3 tests (2 firing)

A protected branch rule was destroyed or its overrides changed. Removing protection on a default branch is the step that makes an unreviewed commit possible, so it usually precedes rather than accompanies the interesting activity.

**Fires when** `action` is one of `protected_branch.destroy`, `protected_branch.policy_override`, `protected_branch.update_allow_force_pushes_enforcement_level`, `protected_branch.update_allow_deletions_enforcement_level`, `repository_ruleset.destroy`

**Likely false positives**

- Repository archival or a deliberate ruleset migration.

**ATT&CK** attack.defense_evasion

### 🟠 high — GitHub Org Owner or Admin Granted

`6e0a9c37-2f81-4b54-97d6-8a9b0c1d2e34` · [`rules/github/org_member_privilege_change.yml`](../rules/github/org_member_privilege_change.yml) · 3 tests (2 firing)

A member was promoted to organization owner, or an outside collaborator was added with admin rights. Either grants control over every repository the org holds.

**Fires when** (`action` is `org.update_member` and `permission` is `admin`) **or** (`action` is one of `org.add_member`, `org.invite_member` and `permission` is `admin`)

**Likely false positives**

- Planned onboarding of a new platform administrator.

**ATT&CK** attack.persistence, attack.privilege_escalation

---

## k8s

### 🔴 critical — Kubernetes Admission Webhook Created Or Modified

`10946f6e-f74f-5fef-843d-c0d3e7188eb2` · [`rules/k8s/k8s_webhook_modified.yml`](../rules/k8s/k8s_webhook_modified.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation or modification of admission webhooks - can be used to intercept and mutate all cluster operations. Ported from samma-io/siem-rules rule k8s-webhook-modified.

**Fires when** `kind` is `Event` and `verb` is one of `create`, `update`, `patch` and `objectRef.resource` is one of `mutatingwebhookconfigurations`, `validatingwebhookconfigurations`

**Likely false positives**

- Installing or upgrading an operator that ships admission webhooks.

**ATT&CK** attack.t1525

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_webhook_modified.yaml>

### 🔴 critical — Kubernetes Anonymous API Request

`58d61fa9-a318-57d1-81d8-10296d50cfcb` · [`rules/k8s/k8s_anonymous_access.yml`](../rules/k8s/k8s_anonymous_access.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects anonymous or unauthenticated API requests which may indicate misconfigured RBAC or unauthorized access. Ported from samma-io/siem-rules rule k8s-anonymous-access.

**Fires when** `kind` is `Event` and `user.username` is `system:anonymous`

**Likely false positives**

- Health checks against /healthz, /livez or /readyz on a cluster that allows anonymous auth for them.

**ATT&CK** attack.t1078

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_anonymous_access.yaml>

### 🔴 critical — Kubernetes CoreDNS ConfigMap Modified

`094f90f0-5024-5852-9167-dabc93e54d87` · [`rules/k8s/k8s_coredns_modified.yml`](../rules/k8s/k8s_coredns_modified.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects modifications to the CoreDNS configmap - may indicate DNS poisoning for lateral movement. Ported from samma-io/siem-rules rule k8s-coredns-modified.

**Fires when** `kind` is `Event` and `objectRef.resource` is `configmaps` and `objectRef.name` is `coredns` and `objectRef.namespace` is `kube-system` and `verb` is one of `update`, `patch`

**Likely false positives**

- A planned CoreDNS configuration change or a cluster upgrade.

**ATT&CK** attack.t1557

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_coredns_modified.yaml>

### 🔴 critical — Kubernetes Events Deleted

`936f57ce-3685-5098-a580-6c4f215e870d` · [`rules/k8s/k8s_event_deleted.yml`](../rules/k8s/k8s_event_deleted.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects deletion of Kubernetes events - may indicate an attacker covering their tracks. Ported from samma-io/siem-rules rule k8s-event-deleted.

**Fires when** `kind` is `Event` and `objectRef.resource` is `events` and `verb` is one of `delete`, `deletecollection`

**Likely false positives**

- The API server's own event TTL garbage collection, if it is audited.

**ATT&CK** attack.t1070

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_event_deleted.yaml>

### 🔴 critical — Kubernetes Namespace Deleted

`35aab55a-b033-53c2-927c-930f6e15305e` · [`rules/k8s/k8s_namespace_deleted.yml`](../rules/k8s/k8s_namespace_deleted.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects deletion of Kubernetes namespaces - potential data destruction or service disruption. Ported from samma-io/siem-rules rule k8s-namespace-deleted.

**Fires when** `kind` is `Event` and `objectRef.resource` is `namespaces` and `verb` is `delete`

**Likely false positives**

- Tearing down an environment or a GitOps prune.

**ATT&CK** attack.t1485

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_namespace_deleted.yaml>

### 🔴 critical — Kubernetes Pod With Host Namespaces Created

`52e0a62e-b6fe-5996-bedd-b89746f5bf80` · [`rules/k8s/k8s_privileged_pod.yml`](../rules/k8s/k8s_privileged_pod.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation of pods with privileged security context or host namespace access - escape to host risk. Ported from samma-io/siem-rules rule k8s-privileged-pod.

**Fires when** (`kind` is `Event` and `objectRef.resource` is `pods` and `verb` is `create`) **and** (`requestObject.spec.hostNetwork` is `true` or `requestObject.spec.hostPID` is `true` or `requestObject.spec.hostIPC` is `true`)

**Likely false positives**

- Node agents (CNI, storage, monitoring) that need host namespaces.

**ATT&CK** attack.t1611, attack.t1610

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_privileged_pod.yaml>

### 🔴 critical — Kubernetes Role Binding Created

`bbfb67d5-6fba-565e-9660-d1bfa6ce2b21` · [`rules/k8s/k8s_clusterrole_binding_created.yml`](../rules/k8s/k8s_clusterrole_binding_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation of ClusterRoleBindings - may indicate privilege escalation especially if binding cluster-admin. Ported from samma-io/siem-rules rule k8s-clusterrole-binding-created.

**Fires when** `kind` is `Event` and `verb` is `create` and `objectRef.resource` is one of `clusterrolebindings`, `rolebindings`

**Likely false positives**

- Helm charts and operators installing their own RBAC.

**ATT&CK** attack.t1098.006, attack.t1078

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_clusterrole_binding_created.yaml>

### 🔴 critical — Kubernetes User Impersonation

`8c01fd33-a911-555a-bd5e-eb73625d05b0` · [`rules/k8s/k8s_impersonation.yml`](../rules/k8s/k8s_impersonation.yml) · 4 tests (2 firing)

> **Status: experimental.**

Detects an API request made while impersonating another identity (kubectl --as / --as-group, or the Impersonate-User header). The audit event of an impersonated request carries impersonatedUser, and user is the impersonator; there is no event with verb impersonate. A refused impersonation records no impersonatedUser: it is a 403, which k8s_forbidden_access covers. Ported from samma-io/siem-rules rule k8s-impersonation.

**Fires when** `kind` is `Event` **and not** `impersonatedUser.username` is `null`

**Likely false positives**

- Administrators testing RBAC with kubectl --as.
- Proxies that act for their users through impersonation (Rancher, Teleport, kube-oidc-proxy, Argo CD sync impersonation); every request they make fires.

**ATT&CK** attack.t1078

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_impersonation.yaml>

### 🟠 high — Kubernetes Attach To Running Container

`0868fa4d-a6b5-53f1-b5dd-de1149f810b0` · [`rules/k8s/k8s_pod_attach.yml`](../rules/k8s/k8s_pod_attach.yml) · 3 tests (2 firing)

> **Status: experimental.**

Detects attaching to a running container - indicates interactive access for lateral movement. Ported from samma-io/siem-rules rule k8s-pod-attach.

**Fires when** `kind` is `Event` and `objectRef.resource` is `pods` and `objectRef.subresource` is `attach` and `verb` is one of `create`, `get`

**Likely false positives**

- An operator debugging a container interactively.

**ATT&CK** attack.t1609

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_pod_attach.yaml>

### 🟠 high — Kubernetes Exec Into Pod

`247af81a-dd65-5cce-b412-6d7a5f98f861` · [`rules/k8s/k8s_pod_exec.yml`](../rules/k8s/k8s_pod_exec.yml) · 3 tests (2 firing)

> **Status: experimental.**

Detects command execution inside a running pod via kubectl exec - indicates lateral movement or container administration. Ported from samma-io/siem-rules rule k8s-pod-exec.

**Fires when** `kind` is `Event` and `objectRef.resource` is `pods` and `objectRef.subresource` is `exec` and `verb` is one of `create`, `get`

**Likely false positives**

- An operator debugging a container; tooling that execs for health checks.

**ATT&CK** attack.t1609

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_pod_exec.yaml>

### 🟠 high — Kubernetes NetworkPolicy Changed

`ec8657f8-a27f-5d47-96e4-76b192c1f7cd` · [`rules/k8s/k8s_network_policy_changed.yml`](../rules/k8s/k8s_network_policy_changed.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation, modification, or deletion of network policies - may weaken network segmentation. Ported from samma-io/siem-rules rule k8s-network-policy-changed.

**Fires when** `kind` is `Event` and `objectRef.resource` is `networkpolicies` and `verb` is one of `create`, `update`, `patch`, `delete`

**Likely false positives**

- Normal application deployments that carry their own policies.

**ATT&CK** attack.t1562.001

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_network_policy_changed.yaml>

### 🟠 high — Kubernetes NodePort Service Created

`631fa06f-c644-58b0-b69d-d2f6c060c2f2` · [`rules/k8s/k8s_nodeport_created.yml`](../rules/k8s/k8s_nodeport_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation of NodePort services which expose cluster ports externally - potential unauthorized network exposure. Ported from samma-io/siem-rules rule k8s-nodeport-created.

**Fires when** `kind` is `Event` and `objectRef.resource` is `services` and `verb` is `create` and `requestObject.spec.type` is `NodePort`

**Likely false positives**

- Services that are meant to be exposed on the node network.

**ATT&CK** attack.t1133

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_nodeport_created.yaml>

### 🟠 high — Kubernetes Pod Created In kube-system

`45e97ba6-efa0-5385-b50f-4f97251ec609` · [`rules/k8s/k8s_kube_system_pod.yml`](../rules/k8s/k8s_kube_system_pod.yml) · 3 tests (1 firing)

> **Status: experimental.**

Detects pod creation in kube-system namespace - may indicate masquerading as system components. Narrowed from the source rule to creates on the pods collection, so an exec or attach into a kube-system pod is not reported as a new pod. Ported from samma-io/siem-rules rule k8s-kube-system-pod.

**Fires when** `kind` is `Event` and `objectRef.resource` is `pods` and `verb` is `create` and `objectRef.namespace` is `kube-system` and `requestURI` matches the regular expression `/pods(\?|$)`

**Likely false positives**

- Cluster add-ons and DaemonSet rollouts in kube-system.

**ATT&CK** attack.t1036

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_kube_system_pod.yaml>

### 🟠 high — Kubernetes Port Forward To Pod

`d76549f4-6bd1-5232-9147-52c368fb03a0` · [`rules/k8s/k8s_port_forward.yml`](../rules/k8s/k8s_port_forward.yml) · 3 tests (2 firing)

> **Status: experimental.**

Detects port forwarding to pods - may indicate protocol tunneling or unauthorized access to internal services. Ported from samma-io/siem-rules rule k8s-port-forward.

**Fires when** `kind` is `Event` and `objectRef.resource` is `pods` and `objectRef.subresource` is `portforward` and `verb` is one of `create`, `get`

**Likely false positives**

- Developers reaching a service through kubectl port-forward.

**ATT&CK** attack.t1572

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_port_forward.yaml>

### 🟠 high — Kubernetes Role Or ClusterRole Modified

`3995db62-57da-57cd-8f11-f21ab43e3c16` · [`rules/k8s/k8s_rbac_modified.yml`](../rules/k8s/k8s_rbac_modified.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects modification of RBAC roles or cluster roles - may indicate privilege escalation or account manipulation. Ported from samma-io/siem-rules rule k8s-rbac-modified.

**Fires when** `kind` is `Event` and `verb` is one of `update`, `patch` and `objectRef.resource` is one of `clusterroles`, `roles`

**Likely false positives**

- Helm upgrades and operators reconciling their own roles.

**ATT&CK** attack.t1098

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_rbac_modified.yaml>

### 🟠 high — Kubernetes Secret Created, Changed Or Deleted

`24c61686-b618-5917-a184-c53dd1196fa6` · [`rules/k8s/k8s_secret_modified.yml`](../rules/k8s/k8s_secret_modified.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation, update, or deletion of secrets - may indicate credential tampering or exfiltration setup. Ported from samma-io/siem-rules rule k8s-secret-modified.

**Fires when** `kind` is `Event` and `objectRef.resource` is `secrets` and `verb` is one of `create`, `update`, `patch`, `delete`

**Likely false positives**

- Deployments, cert-manager renewals and secret operators.

**ATT&CK** attack.t1552.007

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_secret_modified.yaml>

### 🟠 high — Kubernetes Secret Read

`a44d32ae-e879-57ea-9cba-f513d69b3076` · [`rules/k8s/k8s_secret_accessed.yml`](../rules/k8s/k8s_secret_accessed.yml) · 9 tests (5 firing)

> **Status: experimental.**

Detects access to Kubernetes secrets (get/list) which may indicate credential harvesting. Ported from samma-io/siem-rules rule k8s-secret-accessed.

**Fires when** (`kind` is `Event` and `objectRef.resource` is `secrets` and `verb` is one of `get`, `list`, `watch`) **and not** (`verb` is `get` and `user.username` starts with `system:serviceaccount:`) **and not** (`verb` is `list` and `user.username` is one of `system:serviceaccount:argocd:argocd-application-controller`, `system:serviceaccount:ankra:ankra-agent-sa`)

**Likely false positives**

- Controllers that list or watch secrets.
- People reading a secret while debugging.

**ATT&CK** attack.t1552.007

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_secret_accessed.yaml>

### 🟠 high — Kubernetes ServiceAccount Token Requested

`9d723255-9c22-5374-a9b4-97e995fbd4b4` · [`rules/k8s/k8s_token_created.yml`](../rules/k8s/k8s_token_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects service account token generation requests - may indicate credential theft or unauthorized access attempts. Ported from samma-io/siem-rules rule k8s-token-created.

**Fires when** `kind` is `Event` and `objectRef.resource` is `serviceaccounts` and `objectRef.subresource` is `token` and `verb` is `create`

**Likely false positives**

- The kubelet requesting projected tokens for pods.

**ATT&CK** attack.t1528, attack.t1078.004

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_token_created.yaml>

### 🟠 high — Kubernetes Workload Deleted

`991bc12c-060f-56a6-9cfb-9d9c79b3cc15` · [`rules/k8s/k8s_deployment_deleted.yml`](../rules/k8s/k8s_deployment_deleted.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects deletion of deployments, statefulsets, or daemonsets - potential data destruction or service disruption. Ported from samma-io/siem-rules rule k8s-deployment-deleted.

**Fires when** `kind` is `Event` and `verb` is `delete` and `objectRef.resource` is one of `deployments`, `statefulsets`, `daemonsets`

**Likely false positives**

- Uninstalling an application, or a GitOps controller pruning it.

**ATT&CK** attack.t1485

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_deployment_deleted.yaml>

### 🟡 medium — Kubernetes API Request Forbidden

`6663d741-20f1-52a5-bc1d-f98345dd327b` · [`rules/k8s/k8s_forbidden_access.yml`](../rules/k8s/k8s_forbidden_access.yml) · 5 tests (3 firing)

> **Status: experimental.**

Detects 403 Forbidden responses from the API server - indicates RBAC probing or unauthorized access attempts. Ported from samma-io/siem-rules rule k8s-forbidden-access.

**Fires when** (`kind` is `Event` and `responseStatus.code` is `403`) **and not** (`user.username` starts with `system:node:` and `objectRef.resource` is `endpointslices` and `verb` is one of `list`, `watch`)

**Likely false positives**

- Controllers starting before their RBAC is applied; users running a command they lack rights for.
- Node agents other than the kubelet using the node credential.

**ATT&CK** attack.t1613

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_forbidden_access.yaml>

### 🟡 medium — Kubernetes CronJob Created

`fde69c96-1eb9-5b3a-8ceb-1fce61b8a842` · [`rules/k8s/k8s_cronjob_created.yml`](../rules/k8s/k8s_cronjob_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation of CronJob resources which can be used for persistence via scheduled execution. Ported from samma-io/siem-rules rule k8s-cronjob-created.

**Fires when** `kind` is `Event` and `objectRef.resource` is `cronjobs` and `verb` is `create`

**Likely false positives**

- Deployments that ship scheduled jobs (backups, reports).

**ATT&CK** attack.t1053.007

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_cronjob_created.yaml>

### 🟡 medium — Kubernetes Ingress Created

`b7804635-afef-5c26-9940-ca9c7ae99502` · [`rules/k8s/k8s_ingress_created.yml`](../rules/k8s/k8s_ingress_created.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects creation of Ingress resources which expose services externally. Ported from samma-io/siem-rules rule k8s-ingress-created.

**Fires when** `kind` is `Event` and `objectRef.resource` is `ingresses` and `verb` is `create`

**Likely false positives**

- Normal application deployments.

**ATT&CK** attack.t1133

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_ingress_created.yaml>

### 🟡 medium — Kubernetes ServiceAccount Created

`a93db80d-639a-57a7-90f4-0a7b797ea370` · [`rules/k8s/k8s_service_account_created.yml`](../rules/k8s/k8s_service_account_created.yml) · 3 tests (1 firing)

> **Status: experimental.**

Detects creation of new service accounts which could be used for persistence or privilege escalation. Narrowed from the source rule to creates on the serviceaccounts collection, so a token request (serviceaccounts/token) is reported only by k8s_token_created. Ported from samma-io/siem-rules rule k8s-service-account-created.

**Fires when** `kind` is `Event` and `objectRef.resource` is `serviceaccounts` and `verb` is `create` and `requestURI` matches the regular expression `/serviceaccounts(\?|$)`

**Likely false positives**

- Normal application deployments.

**ATT&CK** attack.t1136

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_service_account_created.yaml>

### 🟡 medium — Kubernetes Workload Patched

`afdd1a35-8577-5c03-ab7e-aa9b671de93a` · [`rules/k8s/k8s_workload_patched.yml`](../rules/k8s/k8s_workload_patched.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects patch operations on deployments, daemonsets, or statefulsets - may indicate sidecar injection or unauthorized modification. Ported from samma-io/siem-rules rule k8s-workload-patched.

**Fires when** `kind` is `Event` and `verb` is `patch` and `objectRef.resource` is one of `deployments`, `daemonsets`, `statefulsets`

**Likely false positives**

- kubectl rollout restart, scaling, and GitOps reconciliation.

**ATT&CK** attack.t1610

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_workload_patched.yaml>

### 🔵 low — Kubernetes Identity Check (kubectl auth whoami)

`0cc55620-7b42-5d35-bda1-8849ba1c9be9` · [`rules/k8s/k8s_user_login.yml`](../rules/k8s/k8s_user_login.yml) · 5 tests (2 firing)

> **Status: experimental.**

Detects a SelfSubjectReview, the request behind kubectl auth whoami, which asks the API server which identity a credential authenticates as. Someone holding a token they did not mint (a leaked kubeconfig, a stolen service account token) typically runs this first. Kubernetes has no login event: every request authenticates on its own and is audited as itself. The rule this was ported from, samma-io/siem-rules k8s-user-login, keyed on verb authenticate on users, which the API server never writes. TokenReviews are not a substitute: they are made by components (metrics-server, aggregated API servers, webhook authenticators) checking someone else's token, so user names the reviewer, not the person, and they arrive constantly.

**Fires when** `kind` is `Event` and `verb` is `create` and `objectRef.apiGroup` is `authentication.k8s.io` and `objectRef.resource` is `selfsubjectreviews`

**Likely false positives**

- Administrators running kubectl auth whoami to check which context they are in.

**ATT&CK** attack.t1033, attack.t1078

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_user_login.yaml>
- <https://kubernetes.io/docs/reference/access-authn-authz/authentication/#self-subject-review>

### 🔵 low — Kubernetes Pod Created

`7a014823-d705-52f6-9a1d-d490348e53cb` · [`rules/k8s/k8s_pod_created.yml`](../rules/k8s/k8s_pod_created.yml) · 5 tests (1 firing)

> **Status: experimental.**

Detects new pod creation in the cluster via API server audit logs. Narrowed from the source rule: subresource requests (exec, attach, port-forward, binding) and the pods covered at higher severity by k8s_kube_system_pod and k8s_privileged_pod are excluded, so one request raises one alert. Ported from samma-io/siem-rules rule k8s-pod-created.

**Fires when** (`kind` is `Event` and `objectRef.resource` is `pods` and `verb` is `create` and `requestURI` matches the regular expression `/pods(\?|$)`) **and not** ((`requestObject.spec.hostNetwork` is `true` or `requestObject.spec.hostPID` is `true` or `requestObject.spec.hostIPC` is `true`) **or** `objectRef.namespace` is `kube-system`)

**Likely false positives**

- Every rollout, scale-up and job run. Informational on its own.

**ATT&CK** attack.t1610

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_pod_created.yaml>

### 🔵 low — Kubernetes Pod Logs Read

`ef2e5e80-da23-5adf-8b45-1b7176242284` · [`rules/k8s/k8s_pod_log_access.yml`](../rules/k8s/k8s_pod_log_access.yml) · 2 tests (1 firing)

> **Status: experimental.**

Detects access to pod logs via API - may indicate reconnaissance to extract sensitive data from application output. Ported from samma-io/siem-rules rule k8s-pod-log-access.

**Fires when** `kind` is `Event` and `objectRef.resource` is `pods` and `objectRef.subresource` is `log` and `verb` is `get`

**Likely false positives**

- Log shippers and operators reading logs while debugging.

**ATT&CK** attack.t1613

- <https://github.com/samma-io/siem-rules/blob/main/rules/k8s/k8s_pod_log_access.yaml>

---

## keycloak

### 🟠 high — Keycloak User Impersonation

`a3b0f7c3-8998-4344-9ecc-cc3f4fa7763f` · [`rules/keycloak/keycloak_impersonation.yml`](../rules/keycloak/keycloak_impersonation.yml) · 2 tests (1 firing)

> **Status: experimental.**

An administrator impersonated a user and now holds a session as that user without knowing their password. Legitimate for support, but every use should be expected and recorded.

**Fires when** `type` is `IMPERSONATE`

**Likely false positives**

- Support staff impersonating a user to reproduce a problem.

**ATT&CK** attack.privilege_escalation, attack.t1134

### 🟡 medium — Keycloak Admin Login

`300ce7bd-e100-4215-a748-95af7b176d3d` · [`rules/keycloak/keycloak_admin_login.yml`](../rules/keycloak/keycloak_admin_login.yml) · 4 tests (2 firing)

> **Status: experimental.**

A user logged in to the Keycloak admin console, or got a token through admin-cli. Expected only from administrators at known addresses; an admin-cli login from a new ipAddress is how a stolen admin password is used. Needs successful events logged (KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info).

**Fires when** `type` is `LOGIN` and `clientId` is one of `security-admin-console`, `admin-cli`

**Likely false positives**

- Routine administration; tune by username and ipAddress if logins are frequent.

**ATT&CK** attack.privilege_escalation, attack.t1078

### 🟡 medium — Keycloak Admin Login Failure

`de29537c-a03e-46a4-b5f4-e94dd0bd23ae` · [`rules/keycloak/keycloak_admin_login_failure.yml`](../rules/keycloak/keycloak_admin_login_failure.yml) · 4 tests (2 firing)

> **Status: experimental.**

A login to the Keycloak admin console or with admin-cli (the direct password grant used by scripts and attackers alike) failed. Admin credentials control every realm; check whether ipAddress is expected and whether the username exists.

**Fires when** `type` is `LOGIN_ERROR` and `clientId` is one of `security-admin-console`, `admin-cli`

**Likely false positives**

- An administrator mistyping a password.

**ATT&CK** attack.credential_access, attack.t1110, attack.t1078

### 🟡 medium — Keycloak Client Credentials Failure

`a6b62eda-fccc-4643-8bb6-d52cbc8b11ae` · [`rules/keycloak/keycloak_client_credentials_failure.yml`](../rules/keycloak/keycloak_client_credentials_failure.yml) · 3 tests (2 firing)

> **Status: experimental.**

A service client failed to authenticate with its client secret or signed JWT. Either a deployment carries a stale secret, or someone is trying secrets against a confidential client.

**Fires when** `type` is `CLIENT_LOGIN_ERROR` and `error` is one of `invalid_client_credentials`, `unauthorized_client`, `invalid_client`

**Likely false positives**

- A service deployed with an old secret after rotation; it fails on every token request until fixed.

**ATT&CK** attack.credential_access, attack.t1110, attack.t1528

### 🟡 medium — Keycloak Identity Provider Linked

`83cddc95-d7ad-495b-b059-3710f187f639` · [`rules/keycloak/keycloak_identity_provider_linked.yml`](../rules/keycloak/keycloak_identity_provider_linked.yml) · 3 tests (2 firing)

> **Status: experimental.**

An external identity provider account (Google, GitHub, another OIDC or SAML IdP) was linked to a Keycloak user. Whoever controls the linked account can now log in as this user, so an unexpected link is persistence.

**Fires when** `type` is one of `IDENTITY_PROVIDER_LINK_ACCOUNT`, `FEDERATED_IDENTITY_LINK`

**Likely false positives**

- Users linking their own social login.

**ATT&CK** attack.persistence, attack.t1098

### 🟡 medium — Keycloak MFA Removed

`e763458d-63bf-46a2-9899-a978183548ef` · [`rules/keycloak/keycloak_mfa_removed.yml`](../rules/keycloak/keycloak_mfa_removed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A user removed an OTP or WebAuthn credential. After an account takeover, removing the second factor is how an attacker keeps access and locks the owner out. Confirm with the user.

**Fires when** (`type` is `REMOVE_CREDENTIAL` and `credential_type` is one of `otp`, `webauthn`, `webauthn-passwordless`) **or** `type` is `REMOVE_TOTP`

**Likely false positives**

- A user replacing a lost phone or security key.

**ATT&CK** attack.persistence, attack.defense_evasion, attack.t1556.006

### 🔵 low — Keycloak Login Failure

`8209679c-c141-4378-8c09-361980899b15` · [`rules/keycloak/keycloak_login_failure.yml`](../rules/keycloak/keycloak_login_failure.yml) · 5 tests (2 firing)

> **Status: experimental.**

A user login to Keycloak failed on a bad password, an unknown username or a temporarily locked account. One failure is noise; many for the same username or from the same ipAddress is password guessing or credential stuffing. Admin-console and admin-cli failures are a separate, higher rule.

**Fires when** (`type` is `LOGIN_ERROR` and `error` is one of `invalid_user_credentials`, `user_not_found`, `user_temporarily_disabled`, `invalid_authentication`) **and not** `clientId` is one of `security-admin-console`, `admin-cli`

**Likely false positives**

- A user mistyping a password.

**ATT&CK** attack.credential_access, attack.t1110

### 🔵 low — Keycloak Password Changed or Reset

`839e1dc4-6f5b-4ac3-8362-845e844292fc` · [`rules/keycloak/keycloak_password_changed.yml`](../rules/keycloak/keycloak_password_changed.yml) · 5 tests (3 firing)

> **Status: experimental.**

A user changed or reset their password. Expected now and then; after a run of login failures for the same user, or from an unusual ipAddress, it can be an account takeover being made permanent.

**Fires when** (`type` is `UPDATE_CREDENTIAL` and `credential_type` is `password`) **or** `type` is one of `UPDATE_PASSWORD`, `RESET_PASSWORD`

**Likely false positives**

- Routine password changes.

**ATT&CK** attack.persistence, attack.t1098

---

## m365

### 🟠 high — Microsoft 365 Strong Authentication Disabled

`60de9b57-dc4d-48b9-a6a0-b39e0469f876` · [`rules/m365/mfa_disabled.yml`](../rules/m365/mfa_disabled.yml) · 2 tests (1 firing)

> **Status: experimental.**

Strong (multi-factor) authentication was disabled for a user, as the unified audit log records it.

**Fires when** `source` is `m365` and `feed` is `azuread` and `Operation` contains `Disable Strong Authentication.`

**Likely false positives**

- An admin resetting a user's MFA.

**ATT&CK** attack.credential_access, attack.t1556.006

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/m365/audit/microsoft365_disabling_mfa.yml>

### 🟡 medium — Microsoft 365 Federated Domain Added

`58f88172-a73d-442b-94c9-95eaed3cbb36` · [`rules/m365/federated_domain_added_azuread.yml`](../rules/m365/federated_domain_added_azuread.yml) · 2 tests (1 firing)

> **Status: experimental.**

A domain was added or set up in the directory. Matches Operation values containing both 'domain' and 'add' or 'new', as the SigmaHQ rule does, which is broad on purpose.

**Fires when** `source` is `m365` and `feed` is `azuread` and `Operation` contains `domain`

**Likely false positives**

- Adding a verified domain.

**ATT&CK** attack.persistence, attack.t1484.002

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/m365/audit/microsoft365_new_federated_domain_added_audit.yml>

### 🟡 medium — Microsoft 365 Federated Domain Added In Exchange

`42127bdd-9133-474f-a6f1-97b6c08a4339` · [`rules/m365/federated_domain_added_exchange.yml`](../rules/m365/federated_domain_added_exchange.yml) · 2 tests (1 firing)

> **Status: experimental.**

Add-FederatedDomain was run in Exchange Online.

**Fires when** `source` is `m365` and `feed` is `exchange` and `Workload` is `Exchange` and `Operation` is `Add-FederatedDomain`

**Likely false positives**

- Planned federation changes.

**ATT&CK** attack.persistence, attack.t1484.002

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/m365/exchange/microsoft365_new_federated_domain_added_exchange.yml>

### 🟡 medium — Microsoft 365 Sign-In Failure

`f1a2b3c4-d5e6-4f70-8a91-b2c3d4e5f677` · [`rules/m365/signin_failure.yml`](../rules/m365/signin_failure.yml) · 2 tests (1 firing)

> **Status: experimental.**

A failed Entra sign-in as the unified audit log records it (Operation UserLoginFailed). Same event as the Entra lane's sign-in log, reached by the other route; deliberately medium for the reason given there.

**Fires when** `source` is `m365` and `feed` is `azuread` and `Operation` is `UserLoginFailed`

**Likely false positives**

- A user mistyping a password.

**ATT&CK** attack.credential_access, attack.t1110

- <https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema>

### 🟡 medium — Microsoft 365 Suspicious Email Delivered

`3569aefd-e535-4391-8c18-24bd01a21eaf` · [`rules/m365/suspicious_email_delivered.yml`](../rules/m365/suspicious_email_delivered.yml) · 2 tests (1 firing)

> **Status: experimental.**

Defender for Office 365 threat intelligence recorded an inbound mail that was delivered rather than blocked.

**Fires when** `source` is `m365` and `feed` is `general` and `Workload` is `ThreatIntelligence` and `Operation` is `TIMailData` and `Directionality` is `Inbound`

**Likely false positives**

- Mail later judged benign.

**ATT&CK** attack.initial_access, attack.t1566

- <https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/m365/audit/microsoft365_suspicious_email_delivered.yml>

---

## mail

### 🟠 high — Mail Virus Detected by ClamAV

`14c58d36-ce7e-4c90-afbb-8d7e3c5a6f99` · [`rules/mail/mail_virus_detected_clamav.yml`](../rules/mail/mail_virus_detected_clamav.yml) · 4 tests (2 firing)

> **Status: experimental.**

The ClamAV daemon reported a signature match on a scanned message or attachment. Malware is being delivered to, or sent from, the gateway. Message texts are from the daemons' documented log formats and unverified against a live log line.

**Fires when** `message` matches the regular expression `(instream|stream|fd)\S*: \S+ FOUND`

**Likely false positives**

- The EICAR test string used to test the scanner.

**ATT&CK** attack.initial_access, attack.t1566.001

### 🟠 high — Mail Virus Detected by Rspamd

`25d69e47-df8f-4da1-80c0-9e8f4d6b7aa0` · [`rules/mail/mail_virus_detected_rspamd.yml`](../rules/mail/mail_virus_detected_rspamd.yml) · 3 tests (1 firing)

> **Status: experimental.**

Rspamd's antivirus module reported that a message contained a virus. This is the same event as the ClamAV daemon's own line seen from the filter that rejected it; both are kept because either can be the only one shipped. Message texts are from the daemons' documented log formats and unverified against a live log line.

**Fires when** `message` contains `virus found`

**Likely false positives**

- The EICAR test string used to test the scanner.

**ATT&CK** attack.initial_access, attack.t1566.001

### 🟡 medium — Mail Dovecot Authentication Failed

`f2a36b14-ac5c-4a7e-8d9f-6b5c1a3e4d77` · [`rules/mail/mail_dovecot_auth_failed.yml`](../rules/mail/mail_dovecot_auth_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

Dovecot reported a failed IMAP or POP3 login or a failed PAM or password check. A run of these from one address is password guessing against a mailbox. Message texts are from the daemons' documented log formats and unverified against a live log line.

**Fires when** `message` contains `Aborted login (auth failed` **or** `message` contains `pam_authenticate() failed`

**Likely false positives**

- A user with a stale saved password in a mail client.

**ATT&CK** attack.credential_access, attack.t1110

### 🟡 medium — Mail SASL Authentication Failed

`e1f25a03-9b4b-4f6d-bc8e-5a4b0f2d3c66` · [`rules/mail/mail_sasl_auth_failed.yml`](../rules/mail/mail_sasl_auth_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

Postfix reported a failed SASL authentication on submission. A run of these from one address is password guessing against a mailbox; a valid guess lets the attacker send spam as the user. The engine is stateless, so counting the burst is done on the alerts. Message texts are from the daemons' documented log formats and unverified against a live log line.

**Fires when** `message` matches the regular expression `warning: .*SASL \S+ authentication failed`

**Likely false positives**

- A user with a stale saved password in a mail client.

**ATT&CK** attack.credential_access, attack.t1110

### 🔵 low — Mail Relay Access Denied

`03b47c25-bd6d-4b8f-9eaa-7c6d2b4f5e88` · [`rules/mail/mail_relay_denied.yml`](../rules/mail/mail_relay_denied.yml) · 3 tests (1 firing)

> **Status: experimental.**

Postfix refused to relay a message for an unauthenticated client. Scanners probe for open relays; a flood of these from many addresses is spam-bot or relay hunting. Counting distinct sources is done on the alerts. Message texts are from the daemons' documented log formats and unverified against a live log line.

**Fires when** `message` contains `Relay access denied`

**Likely false positives**

- A misconfigured internal application relaying through the gateway without authentication.

**ATT&CK** attack.initial_access, attack.t1190

---

## okta

### 🟠 high — Okta FastPass Phishing Detection

`ee39a9f7-5a79-4b0a-9815-d36b3cf28d3e` · [`rules/okta/okta_fastpass_phishing_detection.yml`](../rules/okta/okta_fastpass_phishing_detection.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when Okta FastPass prevents a known phishing site.

**Fires when** `outcome.reason` is `FastPass declined phishing attempt` and `outcome.result` is `FAILURE` and `eventType` is `user.authentication.auth_via_mfa`

**Likely false positives**

- Unlikely

**ATT&CK** attack.initial-access, attack.t1566

- <https://sec.okta.com/fastpassphishingdetection>
- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟠 high — Okta New Admin Console Behaviours

`a0b38b70-3cb5-484b-a4eb-c4d8e7bcc0a9` · [`rules/okta/okta_new_behaviours_admin_console.yml`](../rules/okta/okta_new_behaviours_admin_console.yml) · 4 tests (2 firing)

> **Status: test.**

Detects when Okta identifies new activity in the Admin Console.

**Fires when** (`eventType` is `policy.evaluate_sign_on` and `target.displayName` is `Okta Admin Console`) **and** (`debugContext.debugData.behaviors` contains `POSITIVE` or `debugContext.debugData.logOnlySecurityData` contains `POSITIVE`)

**Likely false positives**

- When an admin begins using the Admin Console and one of Okta's heuristics incorrectly identifies the behavior as being unusual.

**ATT&CK** attack.privilege-escalation, attack.persistence, attack.initial-access, attack.stealth, attack.t1078.004

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection>

### 🟠 high — Okta Suspicious Activity Reported by End-user

`07e97cc6-aed1-43ae-9081-b3470d2367f1` · [`rules/okta/okta_suspicious_activity_enduser_report.yml`](../rules/okta/okta_suspicious_activity_enduser_report.yml) · 2 tests (1 firing)

> **Status: test.**

Detects when an Okta end-user reports activity by their account as being potentially suspicious.

**Fires when** `eventType` is `user.account.report_suspicious_activity_by_enduser`

**Likely false positives**

- If an end-user incorrectly identifies normal activity as suspicious.

**ATT&CK** attack.resource-development, attack.t1586.003

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://github.com/okta/workflows-templates/blob/1164f0eb71ce47c9ddc7d850e9ab87b5a2b42333/workflows/suspicious_activity_reported/readme.md>

### 🟠 high — Okta User Session Start Via An Anonymising Proxy Service

`bde30855-5c53-4c18-ae90-1ff79ebc9578` · [`rules/okta/okta_user_session_start_via_anonymised_proxy.yml`](../rules/okta/okta_user_session_start_via_anonymised_proxy.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an Okta user session starts where the user is behind an anonymising proxy service.

**Fires when** `eventType` is `user.session.start` and `securityContext.isProxy` is `true`

**Likely false positives**

- If a user requires an anonymising proxy due to valid justifications.

**ATT&CK** attack.defense-impairment, attack.t1685

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection>

### 🟠 high — Potential Okta Password in AlternateID Field

`91b76b84-8589-47aa-9605-c837583b82a9` · [`rules/okta/okta_password_in_alternateid_field.yml`](../rules/okta/okta_password_in_alternateid_field.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when a user has potentially entered their password into the username field, which will cause the password to be retained in log files.

**Fires when** `legacyEventType` is `core.user_auth.login_failed` **and not** `actor.alternateId` matches the regular expression `(^0oa.*|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,10})`

**Likely false positives**

- Unlikely

**ATT&CK** attack.credential-access, attack.t1552

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://www.mitiga.io/blog/how-okta-passwords-can-be-compromised-uncovering-a-risk-to-user-data>
- <https://help.okta.com/en-us/Content/Topics/users-groups-profiles/usgp-create-character-restriction.htm>

### 🟡 medium — Okta API Token Created

`19951c21-229d-4ccb-8774-b993c3ff3c5c` · [`rules/okta/okta_api_token_created.yml`](../rules/okta/okta_api_token_created.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when a API token is created

**Fires when** `eventType` is `system.api_token.create`

**Likely false positives**

- Legitimate creation of an API token by authorized users

**ATT&CK** attack.persistence

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta API Token Revoked

`cf1dbc6b-6205-41b4-9b88-a83980d2255b` · [`rules/okta/okta_api_token_revoked.yml`](../rules/okta/okta_api_token_revoked.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when a API Token is revoked.

**Fires when** `eventType` is `system.api_token.revoke`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Admin Functions Access Through Proxy

`9058ca8b-f397-4fd1-a9fa-2b7aad4d6309` · [`rules/okta/okta_admin_activity_from_proxy_query.yml`](../rules/okta/okta_admin_activity_from_proxy_query.yml) · 4 tests (1 firing)

> **Status: test.**

Detects access to Okta admin functions through proxy.

**Fires when** `debugContext.debugData.requestUri` contains `admin` and `securityContext.isProxy` is `true`

**Likely false positives**

- False positives are expected if administrators access these function through proxy legitimatly. Apply additional filters if necessary

**ATT&CK** attack.credential-access

- <https://www.beyondtrust.com/blog/entry/okta-support-unit-breach>
- <https://dataconomy.com/2023/10/23/okta-data-breach/>
- <https://blog.cloudflare.com/how-cloudflare-mitigated-yet-another-okta-compromise/>

### 🟡 medium — Okta Admin Role Assigned to an User or Group

`413d4a81-6c98-4479-9863-014785fd579c` · [`rules/okta/okta_admin_role_assigned_to_user_or_group.yml`](../rules/okta/okta_admin_role_assigned_to_user_or_group.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an the Administrator role is assigned to an user or group.

**Fires when** `eventType` is one of `group.privilege.grant`, `user.account.privilege.grant`

**Likely false positives**

- Administrator roles could be assigned to users or group by other admin users.

**ATT&CK** attack.privilege-escalation, attack.persistence, attack.t1098.003

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Admin Role Assignment Created

`139bdd4b-9cd7-49ba-a2f4-744d0a8f5d8c` · [`rules/okta/okta_admin_role_assignment_created.yml`](../rules/okta/okta_admin_role_assignment_created.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when a new admin role assignment is created. Which could be a sign of privilege escalation or persistence

**Fires when** `eventType` is `iam.resourceset.bindings.add`

**Likely false positives**

- Legitimate creation of a new admin role assignment

**ATT&CK** attack.persistence

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Application Modified or Deleted

`7899144b-e416-4c28-b0b5-ab8f9e0a541d` · [`rules/okta/okta_application_modified_or_deleted.yml`](../rules/okta/okta_application_modified_or_deleted.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an application is modified or deleted.

**Fires when** `eventType` is one of `application.lifecycle.update`, `application.lifecycle.delete`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Application Sign-On Policy Modified or Deleted

`8f668cc4-c18e-45fe-ad00-624a981cf88a` · [`rules/okta/okta_application_sign_on_policy_modified_or_deleted.yml`](../rules/okta/okta_application_sign_on_policy_modified_or_deleted.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an application Sign-on Policy is modified or deleted.

**Fires when** `eventType` is one of `application.policy.sign_on.update`, `application.policy.sign_on.rule.delete`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Identity Provider Created

`969c7590-8c19-4797-8c1b-23155de6e7ac` · [`rules/okta/okta_identity_provider_created.yml`](../rules/okta/okta_identity_provider_created.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when a new identity provider is created for Okta.

**Fires when** `eventType` is `system.idp.lifecycle.create`

**Likely false positives**

- When an admin creates a new, authorised identity provider.

**ATT&CK** attack.privilege-escalation, attack.persistence, attack.t1098.001

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection>

### 🟡 medium — Okta MFA Reset or Deactivated

`50e068d7-1e6b-4054-87e5-0a592c40c7e0` · [`rules/okta/okta_mfa_reset_or_deactivated.yml`](../rules/okta/okta_mfa_reset_or_deactivated.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an attempt at deactivating or resetting MFA.

**Fires when** `eventType` is one of `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`

**Likely false positives**

- If a MFA reset or deactivated was performed by a system administrator.

**ATT&CK** attack.persistence, attack.credential-access, attack.defense-impairment, attack.t1556.006

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Network Zone Deactivated or Deleted

`9f308120-69ed-4506-abde-ac6da81f4310` · [`rules/okta/okta_network_zone_deactivated_or_deleted.yml`](../rules/okta/okta_network_zone_deactivated_or_deleted.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an Network Zone is Deactivated or Deleted.

**Fires when** `eventType` is one of `zone.deactivate`, `zone.delete`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Policy Rule Modified or Deleted

`0c97c1d3-4057-45c9-b148-1de94b631931` · [`rules/okta/okta_policy_rule_modified_or_deleted.yml`](../rules/okta/okta_policy_rule_modified_or_deleted.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an Policy Rule is Modified or Deleted.

**Fires when** `eventType` is one of `policy.rule.update`, `policy.rule.delete`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Security Threat Detected

`5c82f0b9-3c6d-477f-a318-0e14a1df73e0` · [`rules/okta/okta_security_threat_detected.yml`](../rules/okta/okta_security_threat_detected.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when an security threat is detected in Okta.

**Fires when** `eventType` is `security.threat.detected`

**Likely false positives**

- Unknown

**ATT&CK** attack.command-and-control

- <https://help.okta.com/oie/en-us/content/topics/security/threat-insight/configure-threatinsight-system-log.htm>
- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Sign-In Failure

`6d2f8a13-4b5e-4c70-9e81-0a1b2c3d4e5f` · [`rules/okta/signin_failure.yml`](../rules/okta/signin_failure.yml) · 3 tests (1 firing)

> **Status: experimental.**

A failed sign-in to Okta (`user.session.start` with outcome FAILURE). Okta is the front door to everything federated behind it, so credential failures here are the precursor to the rest. Deliberately medium: one mistyped password is not an incident, and this earns its keep by volume and by correlation rather than alone. Unlike the SigmaHQ `Password In The AlternateId Field` rule it fires on every failed sign-in, not only on a password typed into the username box.

**Fires when** `source` is `okta` and `eventType` is `user.session.start` and `outcome.result` is `FAILURE`

**Likely false positives**

- A user mistyping a password, which is why this is not high.

**ATT&CK** attack.credential_access, attack.t1110

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta Unauthorized Access to App

`6cc2b61b-d97e-42ef-a9dd-8aa8dc951657` · [`rules/okta/okta_unauthorized_access_to_app.yml`](../rules/okta/okta_unauthorized_access_to_app.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when unauthorized access to app occurs.

**Fires when** `displayMessage` is `User attempted unauthorized access to app`

**Likely false positives**

- User might of believe that they had access.

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🟡 medium — Okta User Account Locked Out

`14701da0-4b0f-4ee6-9c95-2ffb4e73bb9a` · [`rules/okta/okta_user_account_locked_out.yml`](../rules/okta/okta_user_account_locked_out.yml) · 4 tests (1 firing)

> **Status: test.**

Detects when an user account is locked out.

**Fires when** `displayMessage` is `Max sign in attempts exceeded`

**Likely false positives**

- Unknown

**ATT&CK** attack.impact, attack.t1531

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### 🔵 low — Okta Policy Modified or Deleted

`1667a172-ed4c-463c-9969-efd92195319a` · [`rules/okta/okta_policy_modified_or_deleted.yml`](../rules/okta/okta_policy_modified_or_deleted.yml) · 5 tests (2 firing)

> **Status: test.**

Detects when an Okta policy is modified or deleted.

**Fires when** `eventType` is one of `policy.lifecycle.update`, `policy.lifecycle.delete`

**Likely false positives**

- Okta Policies being modified or deleted may be performed by a system administrator.
- Verify whether the user identity, user agent, and/or hostname should be making changes in your environment.
- Okta Policies modified or deleted from unfamiliar users should be investigated. If known behavior is causing false positives, it can be exempted from the rule.

**ATT&CK** attack.impact

- <https://developer.okta.com/docs/reference/api/system-log/>
- <https://developer.okta.com/docs/reference/api/event-types/>

### ⚪ informational — New Okta User Created

`b6c718dd-8f53-4b9f-98d8-93fdca966969` · [`rules/okta/okta_user_created.yml`](../rules/okta/okta_user_created.yml) · 4 tests (1 firing)

> **Status: test.**

Detects new user account creation

**Fires when** `eventType` is `user.lifecycle.create`

**Likely false positives**

- Legitimate and authorized user creation

**ATT&CK** attack.credential-access

- <https://developer.okta.com/docs/reference/api/event-types/>

---

## onepassword

### 🟠 high — 1Password Item Revealed From An Unmanaged Client

`3f1c9a20-5d7b-4e11-8c33-9a1b2c3d4e5f` · [`rules/onepassword/item_revealed_by_unmanaged_client.yml`](../rules/onepassword/item_revealed_by_unmanaged_client.yml) · 3 tests (1 firing)

> **Status: experimental.**

A vault item was revealed or exported through a client that is not a managed 1Password application. Reveal is the action that actually exposes a secret, and an unmanaged client is how one leaves the fleet.

**Fires when** (`source` is `onepassword` and `feed` is `itemusages` and `action` is one of `reveal`, `export`) **and not** `client.app_name` starts with `1Password`

**Likely false positives**

- A newly released 1Password client whose app_name changed.

**ATT&CK** attack.credential_access

- <https://developer.1password.com/docs/events-api/>

### 🟠 high — 1Password Vault Or Group Deleted

`9e4b7c02-1a68-4f53-bc90-6d7e8f9a0b1c` · [`rules/onepassword/vault_or_group_deleted.yml`](../rules/onepassword/vault_or_group_deleted.yml) · 3 tests (1 firing)

> **Status: experimental.**

A vault or a group was deleted. Vault deletion destroys shared credentials for everyone who had access, and group deletion silently removes that access -- so both read as destruction of a control, whether or not they were intended.

**Fires when** `source` is `onepassword` and `feed` is `auditevents` and `action` is `delete` and `object_type` is one of `vault`, `group`

**Likely false positives**

- Planned cleanup of a decommissioned vault.

**ATT&CK** attack.impact

- <https://developer.1password.com/docs/events-api/>

### 🟡 medium — 1Password Sign-In Failure

`7a2d4b61-8e39-4c02-b5d7-1f2e3a4b5c6d` · [`rules/onepassword/signin_failure.yml`](../rules/onepassword/signin_failure.yml) · 3 tests (2 firing)

> **Status: experimental.**

A failed sign-in on the 1Password Events API. Credential failures against the password manager itself are the precursor to everything else in the vault. Deliberately medium: a single mistyped password is not an incident, and this earns its keep by volume and by correlation rather than alone.

**Fires when** `source` is `onepassword` and `feed` is `signinattempts` and `category` is one of `credentials_failed`, `mfa_failed`

**Likely false positives**

- A user mistyping a password, which is why this is not high.

**ATT&CK** attack.credential_access

- <https://developer.1password.com/docs/events-api/>

---

## openappsec

### 🟠 high — open-appsec Attack Detected but Not Blocked

`494fd9fa-7fac-4c8f-bed7-bfed0045df73` · [`rules/openappsec/openappsec_attack_detected_not_blocked.yml`](../rules/openappsec/openappsec_attack_detected_not_blocked.yml) · 4 tests (2 firing)

> **Status: experimental.**

open-appsec saw a critical or high severity web attack (eventData.waapIncidentType) and let it through because the practice is in detect mode. The request reached the application; check its response and logs, and consider prevent mode for this asset.

**Fires when** `eventSeverity` is one of `Critical`, `High` and `eventData.securityAction` is `Detect`

**Likely false positives**

- A new practice in learning or detect mode flagging normal traffic.

**ATT&CK** attack.initial_access, attack.t1190

### 🟡 medium — open-appsec Blocked an Attack

`720aae8c-adc3-4529-af06-178543aba63b` · [`rules/openappsec/openappsec_attack_prevented.yml`](../rules/openappsec/openappsec_attack_prevented.yml) · 3 tests (1 firing)

> **Status: experimental.**

open-appsec blocked a critical or high severity web attack. Nothing reached the application; repeated blocks from one eventData.sourceIP are an attacker or scanner working through the site.

**Fires when** `eventSeverity` is one of `Critical`, `High` and `eventData.securityAction` is `Prevent`

**Likely false positives**

- A false positive blocking a real user; check eventData.httpUriPath.

**ATT&CK** attack.initial_access, attack.t1190

---

## osquery

### 🟠 high — New Setuid Or Setgid Program

`d89d5a42-2876-4520-a9be-0a3caf4b9ad4` · [`rules/osquery/osquery_suid_binary_added.yml`](../rules/osquery/osquery_suid_binary_added.yml) · 4 tests (1 firing)

> **Status: experimental.**

A setuid or setgid program appeared in the host's /usr/bin, /usr/sbin or /usr/local folders. A planted setuid binary is a classic way to keep root. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_suid_binaries` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- A package install or upgrade that ships a setuid helper.

**ATT&CK** attack.privilege_escalation, attack.persistence, attack.t1548.001

### 🟠 high — Program Started From A Temporary Directory

`5cba468f-502e-4cae-8612-20fd3028460b` · [`rules/osquery/osquery_exec_from_tmp.yml`](../rules/osquery/osquery_exec_from_tmp.yml) · 4 tests (2 firing)

> **Status: experimental.**

A host ran a program from /tmp, /var/tmp or /dev/shm (eBPF process event). Dropped payloads are often run from these world-writable folders. Go test binaries (go-build) are left out.

**Fires when** (`name` is `samma_process_events` and `columns.syscall` is `exec` and `columns.path` starts with any of `/tmp/`, `/var/tmp/`, `/dev/shm/`) **and not** `columns.path` contains `/go-build`

**Likely false positives**

- Installers and build tools that unpack and run helpers in /tmp.

**ATT&CK** attack.execution, attack.defense_evasion, attack.t1036

### 🟠 high — SSH Authorized Key Added

`f5156d52-1dd0-490f-8fe2-50b3f6553f52` · [`rules/osquery/osquery_authorized_key_added.yml`](../rules/osquery/osquery_authorized_key_added.yml) · 4 tests (1 firing)

> **Status: experimental.**

A new public key appeared in a user's authorized_keys on the host, so whoever holds the private key can now log in as that user. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_authorized_keys` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- An administrator adding their own or a colleague's key.

**ATT&CK** attack.persistence, attack.t1098.004

### 🟠 high — Shell Opened A Network Connection

`5b5da29f-22bc-4f47-bc3e-f21b67b98f34` · [`rules/osquery/osquery_shell_outbound_connection.yml`](../rules/osquery/osquery_shell_outbound_connection.yml) · 4 tests (2 firing)

> **Status: experimental.**

A shell process (bash, sh, dash, zsh) itself connected to a remote address (eBPF socket event). Shells do not normally open sockets; this is the shape of a reverse shell such as bash -i >& /dev/tcp/host/port.

**Fires when** `name` is `samma_socket_events` and `columns.syscall` is `connect` and `columns.path` ends with any of `/bash`, `/sh`, `/dash`, `/zsh`

**Likely false positives**

- Scripts that use bash's /dev/tcp for health checks.

**ATT&CK** attack.execution, attack.command_and_control, attack.t1059.004

### 🟠 high — Sudo Rules Changed

`0acd5eda-6e17-40eb-8f58-5b621432a43e` · [`rules/osquery/osquery_sudoers_changed.yml`](../rules/osquery/osquery_sudoers_changed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A rule was added to or removed from /etc/sudoers or /etc/sudoers.d on the host. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_sudoers` and `action` is one of `added`, `removed`) **and not** `counter` is `0`

**Likely false positives**

- Configuration management changing sudo rules.

**ATT&CK** attack.privilege_escalation, attack.t1548.003

### 🟡 medium — Account, Sudo Or SSH File Changed

`32bcf951-4eb5-441c-b200-206b48708b86` · [`rules/osquery/osquery_sensitive_file_changed.yml`](../rules/osquery/osquery_sensitive_file_changed.yml) · 4 tests (2 firing)

> **Status: experimental.**

The host's file watch saw a change to /etc/passwd, shadow, group, gshadow, sudoers, the SSH configuration, or a .ssh folder (inotify file event). Reads are not reported.

**Fires when** (`name` is `samma_file_events` and `columns.action` is one of `CREATED`, `UPDATED`, `DELETED`, `MOVED_FROM`, `MOVED_TO`, `ATTRIBUTES_MODIFIED`) **and** (`columns.path` starts with any of `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, `/etc/ssh/` **or** `columns.path` contains `/.ssh/`)

**Likely false positives**

- Password changes, user management and package upgrades that rewrite these files.

**ATT&CK** attack.persistence, attack.credential_access, attack.t1098

### 🟡 medium — Crontab Entry Added

`479a3fc3-6941-422c-8dfa-8e5b632d2891` · [`rules/osquery/osquery_crontab_changed.yml`](../rules/osquery/osquery_crontab_changed.yml) · 4 tests (1 firing)

> **Status: experimental.**

A new entry appeared in a system or user crontab on the host (a changed entry shows as added). The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_crontab` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- Planned changes, or tools that write their own cron entries.

**ATT&CK** attack.persistence, attack.execution, attack.t1053.003

### 🟡 medium — Kernel Module Loaded

`b1c17a8e-5cd5-49bd-8ebd-4b746ce294f3` · [`rules/osquery/osquery_kernel_module_loaded.yml`](../rules/osquery/osquery_kernel_module_loaded.yml) · 4 tests (1 firing)

> **Status: experimental.**

A kernel module that was not loaded before is now loaded on the host. Rootkits load as kernel modules. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_kernel_modules` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- Hardware being plugged in, VPNs, container networking and firewall changes that load modules on demand.

**ATT&CK** attack.persistence, attack.defense_evasion, attack.t1547.006

### 🟡 medium — Local User Account Added

`a315ac12-ae4e-4436-823d-b5e32c969c1a` · [`rules/osquery/osquery_user_added.yml`](../rules/osquery/osquery_user_added.yml) · 4 tests (1 firing)

> **Status: experimental.**

A new account appeared in the host's /etc/passwd. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_users` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- Package installs that create service accounts.

**ATT&CK** attack.persistence, attack.t1136.001

### 🟡 medium — User Added To An Admin Group

`677fdef2-01de-4745-bbb0-f3f64a08cc2f` · [`rules/osquery/osquery_admin_group_member_added.yml`](../rules/osquery/osquery_admin_group_member_added.yml) · 4 tests (1 firing)

> **Status: experimental.**

A user joined root, sudo, wheel, adm or docker on the host. Membership of docker is root-equivalent. The host's first report (counter 0) is the baseline and does not fire.

**Fires when** (`name` is `samma_admin_group_members` and `action` is `added`) **and not** `counter` is `0`

**Likely false positives**

- Onboarding a new administrator.

**ATT&CK** attack.persistence, attack.privilege_escalation, attack.t1098

### 🔵 low — New Listening Port

`372e3d2f-8888-48ec-b5a8-b8830a92a49f` · [`rules/osquery/osquery_new_listening_port.yml`](../rules/osquery/osquery_new_listening_port.yml) · 6 tests (1 firing)

> **Status: experimental.**

A process on the host started listening on a TCP port it was not listening on before. The host's first report (counter 0) is the baseline and does not fire. UDP is left out (most UDP rows are client sockets on random ports, such as DNS lookups), and so is 127.0.0.11, Docker's internal DNS inside a container's network namespace.

**Fires when** (`name` is `samma_listening_ports` and `action` is `added` and `columns.protocol` is `6`) **and not** `counter` is `0` **and not** `columns.address` is `127.0.0.11`

**Likely false positives**

- Developer tools and services that pick a random port.

**ATT&CK** attack.command_and_control, attack.t1571

---

## postgres

### 🟠 high — Postgres Role Made Superuser

`b4a92d70-6e18-4c3a-8f5b-2d1e7c9a0f33` · [`rules/postgres/postgres_superuser_granted.yml`](../rules/postgres/postgres_superuser_granted.yml) · 4 tests (2 firing)

> **Status: experimental.**

A role was created with, or altered to have, the SUPERUSER attribute (pgaudit ROLE class). A new superuser is a path to every database and to the host through COPY PROGRAM. Field names are from CloudNativePG's documented log format and unverified against a live log line.

**Fires when** `logger` is `pgaudit` and `audit.class` is `ROLE` and `audit.command` is one of `CREATE ROLE`, `ALTER ROLE` and `audit.statement` matches the regular expression `(?i)\bSUPERUSER\b`

**Likely false positives**

- Planned administration by the platform team.

**ATT&CK** attack.privilege_escalation, attack.t1078.003

### 🟡 medium — Postgres Authentication Failed

`3d0c6b2e-5a41-4f0b-9c7e-0b8e4a1d2f11` · [`rules/postgres/postgres_auth_failed.yml`](../rules/postgres/postgres_auth_failed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A client failed to authenticate to PostgreSQL (wrong password, or an authorization failure). One is a mistyped password; a burst against one role or from one address is password guessing. The engine is stateless, so counting a burst is done on the alerts, not in the rule. Field names are from CloudNativePG's documented log format and unverified against a live log line.

**Fires when** (`logger` is `postgres` and `record.error_severity` is `FATAL` and `record.sql_state_code` is one of `28P01`, `28000`) **and not** `record.message` contains `no pg_hba.conf entry`

**Likely false positives**

- A client with a stale password after a rotation.

**ATT&CK** attack.credential_access, attack.t1110

### 🟡 medium — Postgres Connection Rejected by pg_hba

`8e17f4c9-2b63-4d85-a0e1-6c3d9b7a5e22` · [`rules/postgres/postgres_connection_rejected_by_hba.yml`](../rules/postgres/postgres_connection_rejected_by_hba.yml) · 3 tests (1 firing)

> **Status: experimental.**

PostgreSQL refused a connection because no pg_hba.conf entry matches the client address, user and database. Something is reaching the database from a place it is not meant to, or without TLS where TLS is required. Field names are from CloudNativePG's documented log format and unverified against a live log line.

**Fires when** `logger` is `postgres` and `record.error_severity` is `FATAL` and `record.message` contains `no pg_hba.conf entry`

**Likely false positives**

- A new application deployed before its network or TLS settings were added.

**ATT&CK** attack.initial_access, attack.t1190

### 🟡 medium — Postgres DDL by a Non-Owner Role

`d6e14f92-8a3a-4e5c-ab7d-4f3a9e1c2b55` · [`rules/postgres/postgres_ddl_by_non_owner.yml`](../rules/postgres/postgres_ddl_by_non_owner.yml) · 4 tests (1 firing)

> **Status: experimental.**

A schema-changing statement (pgaudit DDL class) was run by a role other than the cluster's owner or superuser. CloudNativePG names these app and postgres by default; an application role with DDL rights is a mistake or a stolen credential. The role list is a default and drifts with the cluster, so tune it per deployment. Field names are from CloudNativePG's documented log format and unverified against a live log line.

**Fires when** (`logger` is `pgaudit` and `audit.class` is `DDL`) **and not** `record.user_name` is one of `postgres`, `app`, `streaming_replica`

**Likely false positives**

- A migration job that runs under its own role.

**ATT&CK** attack.persistence, attack.t1565

### 🔵 low — Postgres Role or Privilege Changed

`c5d03e81-7f29-4d4b-9a6c-3e2f8d0b1a44` · [`rules/postgres/postgres_role_changed.yml`](../rules/postgres/postgres_role_changed.yml) · 4 tests (2 firing)

> **Status: experimental.**

A role was created, altered or dropped, or privileges were granted or revoked (pgaudit ROLE class). Role changes are rare on a managed cluster; each one should be traceable to a change. A change that grants SUPERUSER is left to Postgres Role Made Superuser. Field names are from CloudNativePG's documented log format and unverified against a live log line.

**Fires when** (`logger` is `pgaudit` and `audit.class` is `ROLE`) **and not** `audit.statement` matches the regular expression `(?i)\bSUPERUSER\b`

**Likely false positives**

- Application migrations that GRANT on new tables.

**ATT&CK** attack.persistence, attack.t1098

---

## scanner

### 🟠 high — Administrative Or Database Port Reachable On A Scanned Target

`053a9feb-5096-46f4-9a5b-0bdf6d0596f7` · [`rules/scanner/scanner_admin_port_exposed.yml`](../rules/scanner/scanner_admin_port_exposed.yml) · 4 tests (1 firing)

> **Status: experimental.**

The detect port-scanner found a management, database or cluster-internal port (SSH, RDP, PostgreSQL, Redis, the kubelet, ...) accepting connections on a target the organisation scans. This is the schema v2 successor of samma-io/siem-rules nmap-open-port: an ordinary open port is an INFO inventory fact (SAMMA-PORT-OPEN) and does not alert; an exposed admin service is a finding. endpoint carries the host, port and service name.

**Fires when** `schema` is `samma.io/scan/v2` and `kind` is `finding` and `checkId` is `SAMMA-PORT-OPEN-ADMIN`

**Likely false positives**

- A bastion or service that is meant to be public on an admin port, such as SSH on a jump host.

**ATT&CK** attack.discovery, attack.t1046

- <https://github.com/samma-io/siem-rules/blob/main/rules/nmap/nmap-portscan.yaml>
- <https://github.com/samma-io/detect/blob/main/common/samma_finding/catalog/port_scanner.py>

### 🟠 high — High Or Critical Severity Scanner Finding

`3cd1f737-b3f3-40a0-af2a-e460eafe2594` · [`rules/scanner/scanner_high_severity_finding.yml`](../rules/scanner/scanner_high_severity_finding.yml) · 8 tests (3 firing)

> **Status: experimental.**

A Samma detect scanner reported a HIGH or CRITICAL finding on a scanned target: today a deprecated TLS protocol, an expired or invalid certificate, SSH protocol 1, or an expired domain registration. The checkId names the check and endpoint the host and port. Checks with a rule of their own (SAMMA-PORT-OPEN-ADMIN) are excluded so one finding raises one alert. A run message, or a finding at MEDIUM and below, never fires.

**Fires when** (`schema` is `samma.io/scan/v2` and `kind` is `finding` and `severity` is one of `HIGH`, `CRITICAL`) **and not** `checkId` is `SAMMA-PORT-OPEN-ADMIN`

**Likely false positives**

- A test or staging host that is knowingly left on an old configuration.

- <https://github.com/samma-io/detect#the-check-catalogue>

### 🟠 high — Nikto Finding With An OSVDB Reference

`986854c1-e287-4db1-bf23-82d4fa901a9a` · [`rules/scanner/scanner_nikto_osvdb_finding.yml`](../rules/scanner/scanner_nikto_osvdb_finding.yml) · 4 tests (1 firing)

> **Status: experimental.**

The classic nikto scanner (samma-io/nikto, run by the operator as nikto) reported a finding that Nikto ties to a known OSVDB entry. nikto still emits legacy v1 records through sammaParser, one per row of Nikto's CSV report: host, ip, port, OSVDB, request, nikto_url, finding. The image installs Ubuntu's Nikto 2.1.5, whose CSV writes OSVDB-<n> with n=0 for a finding without an entry and leaves the column empty on the per-host banner row; both are excluded. Ported from samma-io/siem-rules rule nikto-critical-finding.

**Fires when** `type` is `Nikto` and `OSVDB` matches the regular expression `^OSVDB-[1-9]`

**Likely false positives**

- Informational OSVDB entries (directory indexing, default files) on hosts where they are expected.

**ATT&CK** attack.initial_access, attack.t1190

- <https://github.com/samma-io/siem-rules/blob/main/rules/nikto/nikto-findings.yaml>
- <https://github.com/samma-io/nikto/blob/main/code/scan.py>

### 🟡 medium — Open TCP Port Reported By The nmap Scanner

`8667c34a-e4b6-4fb4-95da-c959b9432be3` · [`rules/scanner/scanner_nmap_open_tcp_port.yml`](../rules/scanner/scanner_nmap_open_tcp_port.yml) · 6 tests (1 firing)

> **Status: experimental.**

The classic nmap port scanner (samma-io/nmap nmap_portscanner.py, run by the operator as nmap/port) listed a TCP port on a scanned target. nmap still emits legacy v1 records through sammaParser -- type, scanner, target, port and protocol at the top level plus the samma-io block -- and no schema field. The record does not carry the port state, so this fires on every port nmap lists, which is the open ones in the common case. Ported from samma-io/siem-rules rule nmap-open-port.

**Fires when** `type` is `nmap` and `scanner` is `nmap_port` and `protocol` is `tcp`

**Likely false positives**

- Every service the target is meant to expose (80, 443). Tune per target.

**ATT&CK** attack.discovery, attack.t1046

- <https://github.com/samma-io/siem-rules/blob/main/rules/nmap/nmap-portscan.yaml>
- <https://github.com/samma-io/nmap/blob/main/nmap_portscanner.py>

---

## slack

### 🟡 medium — Slack App Added To The Workspace

`5c8e1f34-2b70-4a95-8d16-3e4f5a6b7c8d` · [`rules/slack/app_added_to_workspace.yml`](../rules/slack/app_added_to_workspace.yml) · 3 tests (1 firing)

> **Status: experimental.**

A third-party app was added to the workspace. App install is the shortest path to bulk Slack data access and it needs no password, so every install is worth a look even though most are routine. Deliberately not scoped to dangerous permissions. team.integrationLogs does not return a scope field in practice -- 0 of the live records carry one, though Slack's API documentation lists it -- so a rule that filtered on scope would load, report healthy and never fire. Triage on app_type and user_name instead, which are always present.

**Fires when** `source` is `slack` and `feed` is `integrationlogs` and `change_type` is `added`

**Likely false positives**

- Any approved integration being installed, which is most of them. This is a visibility rule; the judgement is in the triage, not the match.

**ATT&CK** attack.persistence, attack.collection

- <https://api.slack.com/scopes>
- <https://api.slack.com/methods/team.integrationLogs>

### 🟡 medium — Slack Sign-In From A Hosting Or Anonymising Network

`2f8c4b17-6d93-4e51-a072-5b8c9d0e1f23` · [`rules/slack/signin_from_hosting_provider.yml`](../rules/slack/signin_from_hosting_provider.yml) · 5 tests (2 firing)

> **Status: experimental.**

A Slack sign-in came from an address belonging to a hosting provider or commercial VPN rather than a consumer or corporate network. Staff sign in from ISPs; an address in a data centre means either a proxy chosen to obscure origin, or a session being driven from infrastructure rather than a laptop. This workspace is on Business+, which has no audit log at all -- team.accessLogs is the only sign-in visibility that exists here, so it is worth using well. Cloudflare Warp is excluded deliberately: it is the corporate VPN and is the single largest source of sign-ins on this lane. Alerting on it would bury the rule within a day.

**Fires when** (`source` is `slack` and `feed` is `accesslogs`) **and** `isp` is one of `Datacamp`, `OVHcloud`, `Servers Tech Fzco`, `Amazon.com`, `Cloudflare` **and not** `isp` is `Cloudflare Warp`

**Likely false positives**

- An engineer working through a personal VPN. Worth asking about rather than assuming; the answer is usually quick.
- A Slack app or integration calling from cloud infrastructure. Those appear with an ApiApp user agent and are worth distinguishing before tuning.

**ATT&CK** attack.initial_access, attack.t1078.004

- <https://api.slack.com/methods/team.accessLogs>

---

## traefik

### 🟠 high — JNDI Lookup Injection (Log4Shell) In Request

`af8fa178-5824-4cf6-b1a2-59309dd84763` · [`rules/traefik/traefik_jndi_injection.yml`](../rules/traefik/traefik_jndi_injection.yml) · 3 tests (2 firing)

> **Status: experimental.**

A ${jndi: lookup, plain or URL-encoded, in the request URI or User-Agent. This is the Log4Shell (CVE-2021-44228) exploit string; any Java backend that logs it with a vulnerable Log4j 2 will reach out to the attacker's LDAP or RMI server.

**Fires when** `RequestPath` contains any of `${jndi:`, `%24%7Bjndi:`, `%24%7Bjndi%3A`, `%24%7bjndi%3a`, `${${`, `%24%7B%24%7B` **or** `request_User-Agent` contains any of `${jndi:`, `${${`

**Likely false positives**

- None expected outside security testing.

**ATT&CK** attack.initial_access, attack.t1190, cve.2021-44228

### 🟠 high — Sensitive File Served With HTTP 200

`d702f7b4-770f-4eaf-8399-a5bd832a8566` · [`rules/traefik/traefik_sensitive_file_served.yml`](../rules/traefik/traefik_sensitive_file_served.yml) · 4 tests (2 firing)

> **Status: experimental.**

A request for a secrets-bearing path (.env, .git, credentials, wp-config.php, actuator env or heapdump) was answered 200. Unlike the probe rule, this means a backend may really have handed out the file. Check the response size and the backend behind RouterName.

**Fires when** `RequestPath` contains any of `/.env`, `/.git/`, `/.git/config`, `/.aws/credentials`, `/.ssh/id_rsa`, `/.htpasswd`, `/wp-config.php`, `/.svn/`, `/config.json`, `/.npmrc`, `/.docker/config.json`, `/server-status`, `/phpinfo.php`, `/actuator/env`, `/actuator/heapdump` and `DownstreamStatus` is `200`

**Likely false positives**

- Single-page apps that answer every path with index.html and 200; check DownstreamContentSize against the normal page size.

**ATT&CK** attack.credential_access, attack.t1552.001, attack.collection

### 🟡 medium — Path Traversal Attempt In Request

`7f8e0d55-a1f7-46d9-bf8a-6939538f075f` · [`rules/traefik/traefik_path_traversal.yml`](../rules/traefik/traefik_path_traversal.yml) · 4 tests (3 firing)

> **Status: experimental.**

The request URI carries a directory traversal sequence (../, or its URL-encoded forms) or names a well-known system file such as /etc/passwd. Traefik passes the raw URI to the backend, so a vulnerable backend may resolve it outside its web root.

**Fires when** `RequestPath` contains any of `../`, `..%2f`, `..%2F`, `%2e%2e`, `%2E%2E`, `..\`, `..%5c`, `..%5C`, `/etc/passwd`, `/etc/shadow`, `/proc/self/environ`, `win.ini`

**Likely false positives**

- Clients that send unnormalised relative links (rare).

**ATT&CK** attack.initial_access, attack.t1190

### 🟡 medium — SQL Injection Pattern In Request

`2fe2a4a0-b2c1-4462-bf1e-5872b9746f8a` · [`rules/traefik/traefik_sql_injection.yml`](../rules/traefik/traefik_sql_injection.yml) · 3 tests (2 firing)

> **Status: experimental.**

The request URI holds a classic SQL injection payload: UNION SELECT, tautologies such as ' OR 1=1, time-based probes (SLEEP(, WAITFOR DELAY, pg_sleep) or information_schema lookups, plain or URL-encoded. A 200 or 500 answer is worth a look at the backend logs.

**Fires when** `RequestPath` contains any of `union select`, `union%20select`, `union+select`, `UNION%20SELECT`, `UNION+SELECT`, `UNION SELECT`, `%27%20or%201%3d1`, `' or 1=1`, `%27+or+1%3d1`, `%27%20OR%201%3D1`, `sleep(`, `SLEEP(`, `sleep%28`, `SLEEP%28`, `pg_sleep`, `waitfor%20delay`, `WAITFOR%20DELAY`, `information_schema`

**Likely false positives**

- Search pages or APIs that legitimately take SQL-like text (database admin tools, documentation search).

**ATT&CK** attack.initial_access, attack.t1190

### 🔵 low — Known Attack Tool User Agent

`26636da1-a6e1-4eb7-9dab-0867e60d5b53` · [`rules/traefik/traefik_scanner_user_agent.yml`](../rules/traefik/traefik_scanner_user_agent.yml) · 4 tests (2 firing)

> **Status: experimental.**

The request carries the User-Agent of a vulnerability scanner or brute-force tool (sqlmap, nikto, nuclei, wpscan, gobuster, ffuf, ...). Needs the access log to keep the User-Agent header. Low because these tools rarely hide and the traffic is mostly noise; it is useful for seeing who is mapping you.

**Fires when** `request_User-Agent` contains any of `sqlmap`, `nikto`, `nuclei`, `wpscan`, `gobuster`, `dirbuster`, `feroxbuster`, `ffuf`, `masscan`, `zgrab`, `Nmap Scripting Engine`, `acunetix`, `netsparker`, `Hydra`, `WhatWeb`, `jaeles`, `commix`

**Likely false positives**

- Samma's own scanner jobs (nikto, nmap) against your own targets; filter on their source address if they reach this entry point.
- Authorised penetration tests.

**ATT&CK** attack.reconnaissance, attack.t1595.002

### 🔵 low — Request For A Sensitive File Path

`04310b37-d7db-4b1e-9c00-129cd6b49484` · [`rules/traefik/traefik_sensitive_file_probe.yml`](../rules/traefik/traefik_sensitive_file_probe.yml) · 5 tests (2 firing)

> **Status: experimental.**

A client asked for a file that should never be served: .env, .git, cloud or SSH credentials, wp-config.php, Spring actuator dumps and similar. Internet-facing proxies see these probes constantly from scanners, so this is low on its own; an answer of 200 is left to the companion rule Sensitive File Served With HTTP 200, which is high.

**Fires when** `RequestPath` contains any of `/.env`, `/.git/`, `/.git/config`, `/.aws/credentials`, `/.ssh/id_rsa`, `/.htpasswd`, `/wp-config.php`, `/.svn/`, `/config.json`, `/.npmrc`, `/.docker/config.json`, `/server-status`, `/phpinfo.php`, `/actuator/env`, `/actuator/heapdump` **and not** `DownstreamStatus` is `200`

**Likely false positives**

- Mass internet scanners; expect a steady background rate on public entry points.

**ATT&CK** attack.reconnaissance, attack.t1595.003

---

## trivy

### 🟠 high — Trivy Critical Vulnerability in Running Image

`c371eeb3-117f-440b-83a2-e5d3d8c8fe5d` · [`rules/trivy/trivy_critical_vulnerability.yml`](../rules/trivy/trivy_critical_vulnerability.yml) · 3 tests (1 firing)

> **Status: experimental.**

trivy-operator found at least one CRITICAL vulnerability in an image that runs in the cluster. findings lists up to 20 critical or high CVEs with the fixed version; resource names the workload. Rebuild or upgrade the image.

**Fires when** `kind` is `VulnerabilityReport` and `critical` is `true`

**Likely false positives**

- A CVE in a package the application never loads; accept it in trivy-operator, not here.

**ATT&CK** attack.initial_access, attack.t1190

### 🟠 high — Trivy Exposed Secret in Image

`cbe43397-073f-42e0-9d53-a104a285d52c` · [`rules/trivy/trivy_exposed_secret.yml`](../rules/trivy/trivy_exposed_secret.yml) · 3 tests (1 firing)

> **Status: experimental.**

trivy-operator found a secret (a cloud key, token or private key) baked into an image that runs in the cluster. findings names the rule and the file; the secret itself is not forwarded. Rotate the secret, then rebuild the image without it.

**Fires when** `kind` is `ExposedSecretReport` **and not** `secrets` is `0`

**Likely false positives**

- Test fixtures or example keys shipped in an image.

**ATT&CK** attack.credential_access, attack.t1552.001

### 🟡 medium — Trivy Critical RBAC Permission

`5f48da95-c7ef-44cf-8c58-6043656a4e43` · [`rules/trivy/trivy_critical_rbac.yml`](../rules/trivy/trivy_critical_rbac.yml) · 2 tests (1 firing)

> **Status: experimental.**

trivy-operator found a Role or ClusterRole granting a CRITICAL permission, such as managing secrets cluster-wide, escalating or impersonating. Whoever is bound to it can take over namespaces or the cluster.

**Fires when** `kind` is one of `RbacAssessmentReport`, `ClusterRbacAssessmentReport` and `critical` is `true`

**Likely false positives**

- Controllers and operators that need broad permissions by design.

**ATT&CK** attack.privilege_escalation, attack.t1078.004

### 🟡 medium — Trivy Critical Workload Misconfiguration

`329e790e-08ff-47bc-aae0-1843004ee7a5` · [`rules/trivy/trivy_critical_misconfiguration.yml`](../rules/trivy/trivy_critical_misconfiguration.yml) · 3 tests (1 firing)

> **Status: experimental.**

trivy-operator found a CRITICAL misconfiguration in a workload or node: for example a privileged container, a host path mount or host networking. findings lists the failed checks (KSV ids).

**Fires when** `kind` is one of `ConfigAuditReport`, `ClusterConfigAuditReport`, `InfraAssessmentReport` and `critical` is `true`

**Likely false positives**

- System workloads (CNI, storage, monitoring agents) that need privileges by design.

**ATT&CK** attack.privilege_escalation, attack.t1611

---

## waf

### 🟡 medium — AWS WAF Rate-Based Rule Blocked Requests

`5b0e6a3c-2f4d-4c8e-9a71-3d2c1b0a9e81` · [`rules/waf/waf_rate_based_rule_blocked.yml`](../rules/waf/waf_rate_based_rule_blocked.yml) · 3 tests (1 firing)

> **Status: experimental.**

A rate-based rule in a web ACL blocked a request, which means one client IP crossed the rule's request limit inside its window. That is a burst of traffic from one source - credential stuffing, scraping, or a flood. WAF does the counting; this fires once per blocked request, so expect a run of alerts during an event.

**Fires when** `source` is `waf` and `terminatingRuleType` is `RATE_BASED` and `action` is `BLOCK`

**Likely false positives**

- A legitimate client or a load test behind one NAT address that exceeds the limit.

**ATT&CK** attack.impact, attack.t1498

- <https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>

### 🔵 low — AWS WAF Managed Rule Group Blocked Request

`8c1f4d92-6a3b-4e57-b0c8-7e9d2a1f3b64` · [`rules/waf/waf_managed_rule_group_blocked.yml`](../rules/waf/waf_managed_rule_group_blocked.yml) · 4 tests (2 firing)

> **Status: experimental.**

A request was blocked by a rule group (an AWS managed rule group such as the SQL injection, core rule set or known bad inputs sets, or one of your own). Each hit is a request that looked like an attack on the application. Level is low because internet-facing sites see these constantly; it earns its keep when it spikes or comes from one client.

**Fires when** `source` is `waf` and `action` is `BLOCK` and `terminatingRuleType` is one of `MANAGED_RULE_GROUP`, `GROUP`

**Likely false positives**

- A managed rule that matches a legitimate payload (a false positive in the rule set); tune it with a rule action override in the web ACL.

**ATT&CK** attack.initial_access, attack.t1190

- <https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>

---

## wazuh

### 🟠 high — High Severity Wazuh Alert

`e7d98a0e-69be-4ce0-93bb-e80b5fa0b73f` · [`rules/wazuh/wazuh_high_severity_alert.yml`](../rules/wazuh/wazuh_high_severity_alert.yml) · 3 tests (2 firing)

> **Status: experimental.**

Wazuh raised an alert at level 12 or above, which its rule classification reserves for high-importance events. This forwards Wazuh's own severity judgement so that a serious alert from any Wazuh rule reaches the alert queue.

**Fires when** `feed` is `alerts` and `rule.level` is at least `12`

**Likely false positives**

- A noisy Wazuh rule whose level has been raised locally.

### 🟠 high — SSH Brute Force Detected By Wazuh

`e6cb1b50-cf33-4cf7-816c-43b0e47a9e36` · [`rules/wazuh/wazuh_ssh_brute_force.yml`](../rules/wazuh/wazuh_ssh_brute_force.yml) · 3 tests (2 firing)

> **Status: experimental.**

Wazuh correlated repeated sshd authentication failures on a monitored host (Wazuh rules 5712 and 5720, both level 10, so below the high severity threshold rule). Someone is guessing credentials against that host.

**Fires when** `feed` is `alerts` and `rule.id` is one of `5712`, `5720`

**Likely false positives**

- A misconfigured automation account retrying with a stale key or password.

**ATT&CK** attack.credential-access, attack.t1110

### 🟡 medium — Crontab Changed On A Wazuh Agent

`69129820-20a2-45f5-af31-15d4b625ba97` · [`rules/wazuh/wazuh_crontab_changed.yml`](../rules/wazuh/wazuh_crontab_changed.yml) · 3 tests (2 firing)

> **Status: experimental.**

A monitored host reported that a user's crontab, or root's, was replaced (Wazuh rules 2832 and 2833). A new cron job is a common way to keep access to a host.

**Fires when** `feed` is `alerts` and `rule.id` is one of `2832`, `2833`

**Likely false positives**

- Planned changes, or tools that rewrite a user's crontab on a schedule.

**ATT&CK** attack.persistence, attack.t1053.003

### 🟡 medium — Failed Or Unauthorized Sudo On A Wazuh Agent

`906297a9-b296-4f77-97b4-9332502f6807` · [`rules/wazuh/wazuh_sudo_failed.yml`](../rules/wazuh/wazuh_sudo_failed.yml) · 3 tests (2 firing)

> **Status: experimental.**

A monitored host reported a failed sudo: a wrong password, three wrong passwords in a row, or a user who is not in sudoers (Wazuh rules 5401, 5404 and 5405). An attacker on a user account tries sudo to get root.

**Fires when** `feed` is `alerts` and `rule.id` is one of `5401`, `5404`, `5405`

**Likely false positives**

- A user mistyping their password at the sudo prompt.

**ATT&CK** attack.privilege-escalation, attack.t1548.003

### 🟡 medium — User Account Added Or Changed On A Wazuh Agent

`214dca2c-85aa-4056-9182-baa11cef3b4e` · [`rules/wazuh/wazuh_user_account_change.yml`](../rules/wazuh/wazuh_user_account_change.yml) · 3 tests (2 firing)

> **Status: experimental.**

A monitored host reported a new local user or a change to an existing one (Wazuh rules 5902 and 5904). A new or altered account is a common way to keep access to a compromised host.

**Fires when** `feed` is `alerts` and `rule.id` is one of `5902`, `5904`

**Likely false positives**

- Planned administration or configuration management creating accounts.

**ATT&CK** attack.persistence, attack.t1136

### 🟡 medium — User Ran Sudo For The First Time On A Wazuh Agent

`4dfeed67-9eff-4f99-a5a0-828958f7e441` · [`rules/wazuh/wazuh_sudo_first_use.yml`](../rules/wazuh/wazuh_sudo_first_use.yml) · 2 tests (1 firing)

> **Status: experimental.**

Wazuh saw a user run sudo for the first time on a monitored host (Wazuh rule 5403). A new sudo user can mean a new admin, or an account that was just given rights it should not have. Every later sudo by the same user is routine (5407) and does not alert.

**Fires when** `feed` is `alerts` and `rule.id` is `5403`

**Likely false positives**

- A new administrator, or a service started through sudo for the first time after the agent was installed.

**ATT&CK** attack.privilege-escalation, attack.t1548.003

### 🔵 low — AppArmor Denied An Operation On A Wazuh Agent

`a9d21b1b-00a6-40d3-a748-586c5bd77caa` · [`rules/wazuh/wazuh_apparmor_denied.yml`](../rules/wazuh/wazuh_apparmor_denied.yml) · 3 tests (2 firing)

> **Status: experimental.**

AppArmor blocked a confined program on a monitored host (Wazuh rules 52002 and 52003; 52003 is a denied exec). Usually a profile that is too tight, but also what a compromised confined process trying to break out looks like. Kept low: desktops with snaps produce these routinely.

**Fires when** `feed` is `alerts` and `rule.id` is one of `52002`, `52003`

**Likely false positives**

- Snap and desktop application profiles that are stricter than the program needs.

**ATT&CK** attack.defense-evasion, attack.t1562.001

### 🔵 low — Failed Login On A Wazuh Agent

`ab336644-2a31-4d06-8625-5d8e42bc29ab` · [`rules/wazuh/wazuh_login_failed.yml`](../rules/wazuh/wazuh_login_failed.yml) · 3 tests (2 firing)

> **Status: experimental.**

A monitored host reported a failed local or SSH login: a wrong password for PAM or unix_chkpwd, an unknown user, or an sshd authentication failure (Wazuh rules 5503, 5504, 5557, 5710, 5716 and 5758). One failure is usually a typo; repeated failures are caught at high level by the SSH brute force rule (5712, 5720). Kept low so the trail exists without paging anyone.

**Fires when** `feed` is `alerts` and `rule.id` is one of `5503`, `5504`, `5557`, `5710`, `5716`, `5758`

**Likely false positives**

- A mistyped password, a screen locker, or a script with a stale password.

**ATT&CK** attack.credential-access, attack.t1110.001

### 🔵 low — Wazuh Agent Connected For The First Time Or Removed

`25bae5f2-0e1e-417e-b61a-d4679493998d` · [`rules/wazuh/wazuh_agent_enrolled_or_removed.yml`](../rules/wazuh/wazuh_agent_enrolled_or_removed.yml) · 3 tests (2 firing)

> **Status: experimental.**

A new agent connected to the Wazuh manager, or an agent was removed (Wazuh rules 501 and 505). Agents enroll with a shared password, so an unexpected agent may mean that password has leaked, and a removed agent stops monitoring its host.

**Fires when** `feed` is `alerts` and `rule.id` is one of `501`, `505`

**Likely false positives**

- Planned enrollment or decommissioning of a host.

**ATT&CK** attack.defense-evasion, attack.t1562.001

---

## workspace

### 🔴 critical — Google Workspace Admin Role Granted

`8d3f5c72-9a41-4b63-a7e8-2c3d4e5f6a7b` · [`rules/workspace/admin_role_granted.yml`](../rules/workspace/admin_role_granted.yml) · 5 tests (2 firing)

> **Status: experimental.**

A user was assigned an administrator role or granted an admin privilege. Privilege grant in the identity provider is the highest-leverage change anyone can make in the estate, because everything else federates from it.

**Fires when** `source` is `workspace` and `feed` is `admin` and `name` is one of `ASSIGN_ROLE`, `GRANT_ADMIN_PRIVILEGE`, `GRANT_DELEGATED_ADMIN_PRIVILEGES`

**Likely false positives**

- A planned administrator onboarding.

**ATT&CK** attack.privilege_escalation

- <https://developers.google.com/admin-sdk/reports/v1/appendix/activity/admin>

### 🔴 critical — Google Workspace Two-Step Verification Disabled

`4b7e2a95-3c18-4d76-9e02-7a8b9c0d1e2f` · [`rules/workspace/two_step_verification_disabled.yml`](../rules/workspace/two_step_verification_disabled.yml) · 2 tests (1 firing)

> **Status: experimental.**

Enforcement of two-step verification was turned off, for the org or for a user. This is the control that makes a stolen Workspace password survivable, and turning it off is a standard step before account takeover.

**Fires when** `source` is `workspace` and `feed` is `admin` and `name` is one of `UNENFORCE_STRONG_AUTHENTICATION`, `ALLOW_STRONG_AUTHENTICATION`, `TURN_OFF_2_STEP_VERIFICATION`

**Likely false positives**

- A documented break-glass change during an MFA migration.

**ATT&CK** attack.defense_evasion, attack.persistence

- <https://developers.google.com/admin-sdk/reports/v1/appendix/activity/admin>

