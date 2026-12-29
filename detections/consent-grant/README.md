# Detection #1: Risky app consent (consent phishing)

## The attack

The attacker gets a user to consent to an app with risky permissions, so the attacker has a foothold in the tenant. The trick is a phishing link that opens Microsoft's real consent page, so nothing looks fake. One click on Accept gives the app permissions like reading, writing and sending that user's mail, plus offline_access.

offline_access is what keeps the attacker in. It gives the app a long-lived token, and the consent stays until someone revokes it, so a password reset doesn't remove it. If an admin consents for the whole organization (AllPrincipals), the app can reach everyone's mailbox, not just one user's.

## What the log shows

Consents are in the AuditLogs table, under the operation "Consent to application". The permissions are buried: TargetResources is a list, and inside it modifiedProperties is another list. I use mv-expand to get one row per item, then keep the item named ConsentAction.Permissions. Its newValue text holds the scopes and the ConsentType. ConsentType tells me if one user consented for themselves (Principal) or an admin consented for the whole tenant (AllPrincipals). It sits inside that text, so I pull it out with extract.

## The rule

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Consent to application"
| mv-expand tr = TargetResources
| mv-expand mp = tr.modifiedProperties
| where tostring(mp.displayName) == "ConsentAction.Permissions"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend App = tostring(TargetResources[0].displayName)
| where tostring(mp.newValue) has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite", "offline_access", "User.ReadWrite.All", "DelegatedPermissionGrant.ReadWrite.All")
| extend ConsentType = extract(@"ConsentType:\s*(\w+)", 1, tostring(mp.newValue))
| project TimeGenerated, Actor, App, ConsentType
```

- `AuditLogs`: look in the AuditLogs table.
- `ago(1d)`: only the last day, so each run alerts on new consents, not old ones.
- `OperationName`: only consent events.
- First `mv-expand`: TargetResources is a list, so I get one row per item, called tr.
- Second `mv-expand`: same for modifiedProperties inside it, called mp.
- `where ... "ConsentAction.Permissions"`: keep only the permissions row, found by its name.
- `Actor`: who approved it. InitiatedBy is a box, not a list, so I read it with dots.
- `App`: the app's name.
- `has_any`: the risky-permission filter. It looks for these words inside the long permissions text.
- `ConsentType`: pull Principal or AllPrincipals out of the text with extract.
- `project`: show only the columns that matter, to cut the noise.

## Proof

Tested in my own lab tenant only.

- Fire check: I consented to my test app with Mail.Read and offline_access. The rule returned one row with the app name, my account and ConsentType Principal. I did it with my admin account consenting for itself, which is why it shows Principal and not AllPrincipals.
- Quiet check: a second test app with only User.Read did not show up.

The screenshot below was run with a 90-day window while testing; the published rule uses `ago(1d)`. The same row appears in both, because the consent happened on Dec 16.

![Proof row, IDs and domain blurred](proof.png)

## Prevention: the lock next to the alarm (Dec 17, 2026)

The rule tells me when a risky consent happens. I also changed the lab tenant so users can't approve risky apps in the first place:

- User consent: allowed only for apps from verified publishers, and only for low-risk permissions.
- Permission classifications: User.Read, openid, profile and email marked as low risk.
- Admin consent workflow: on, with me as the reviewer. Users request an app instead of approving it themselves.

Test: my test user opened the same consent link for my test app (Mail.Read + offline_access). Instead of an Accept button they got "Approval required" and could only request it. I denied the request as reviewer.

![Approval required instead of consent](prevention-request.png)

![Request denied by the reviewer](prevention-denied.png)

The rule is still needed: admins can still approve risky apps, and an attacker can still trick an admin. The settings make it rarer; the rule catches what gets through.

## What to do when it fires

Follow the [runbook](runbook.md): confirm, contain, revoke, check the damage, prevent.

## What it catches

It catches any app that gets a risky permission on my list (Mail.Read, Mail.ReadWrite, Mail.Send, Files.ReadWrite, offline_access, User.ReadWrite.All or DelegatedPermissionGrant.ReadWrite.All), and shows who approved it and whether it was for one user or the whole organization. It checks the last day of logs each time it runs.

## A gap I found (Dec 28, 2026)

The rule fired when I approved a PowerShell sign-in in my lab, 12 minutes after the approval. It asked for User.ReadWrite.All, which can change any user, and DelegatedPermissionGrant.ReadWrite.All, which can give permissions to other apps. Neither was on my list. The rule only fired because the same request included offline_access. Right alert, wrong reason. I added both permissions to the list.

## What it misses

- Any risky permission that isn't on my list.
- Application permissions. When an admin grants an app permissions to act as itself with no user, it can be logged as a different operation, so this rule won't see it.
- It fires on legitimate apps that need mail access too. There's no allow-list.
- One user or the whole organization, the severity is the same. The rule shows ConsentType but doesn't use it to raise the severity.
