# Runbook: someone approved a risky app

Use this when the consent rule (Detection #1) fires. Tested in my own lab tenant on Dec 28, 2026, on three test apps.

Before you start: sign in as an admin, and check you are in the right tenant. In PowerShell, run `Get-MgContext | Select-Object Account, TenantId` before you change anything.

## 1. Confirm: is it bad?

Entra admin center → Enterprise applications → All applications → the app → Permissions.

1. Check **both** tabs, Admin consent and User consent. An empty Admin consent tab does not mean the app is safe. One user may have approved it.
2. Read the permissions. Reading mail, sending mail or changing files is high risk. `offline_access` lets the app keep getting new tokens without the user.
3. Click the user count next to each permission to see who approved it. If an admin approved it, treat it as high risk, even with one permission.
4. Check the consent type in the alert. `Principal` is one user. `AllPrincipals` is the whole tenant.
5. Is the app on the approved list? Does someone own it? If it is known and needed, close the alert and write down why.

Take a screenshot of the permissions and the users now. You lose this page when you delete the app.

![User consent tab for FAke App: mail read, mail send and offline access, approved by one user (columns moved closer together)](runbook-1-permissions.png)

## 2. Contain: stop it

The app → Properties → "Enabled for users to sign-in?" = No → Save. The activation status changes to Deactivated.

This does not remove the permissions. In my test, all of them were still listed after I blocked the app.

![The app after blocking: Deactivated, sign-in set to No](runbook-2-blocked.png)

## 3. Revoke: take the access away

**The app is malicious, or nobody needs it:** delete it from Enterprise applications.

**The app is real but has too much access:** remove only the permission with PowerShell. *The Remove command was not tested in this lab.*

```powershell
Connect-MgGraph -TenantId "<tenant ID>" -Scopes "DelegatedPermissionGrant.ReadWrite.All"
Get-MgOauth2PermissionGrant -Filter "clientId eq '<Object ID>'" | Format-List Id, ConsentType, Scope
Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId "<grant Id>"
```

Use the **Object ID** from Enterprise applications. I used the Application ID first and got a 404 error.

**Then revoke the sessions** of every user who approved it: Users → the user → Revoke sessions. A token the app already has can still work until it expires, often about an hour.

**Check it worked:** Entra admin center → Monitoring & health → Audit logs → Activity = `Remove service principal`. Entra calls an enterprise app a service principal. You should see one Success row for each app you deleted. The block step shows up as `Update service principal`.

![Audit log: three Remove service principal rows, all Success](runbook-3-removed.png)

## 4. Check the damage

- What did the app do between the approval and the block? Search by its Application ID in the sign-in logs, and in the Graph activity logs if you collect them.
- If it could send mail, check the user's sent items and inbox rules.
- Did anyone else approve the same app?
- Tell the user what happened, and tell the manager if data was read or an admin was involved.

## 5. Prevent: stop the next one

- Users can only approve apps from verified publishers with low-risk permissions.
- Everything else goes to an admin through the admin consent workflow.

## Test results

| App | Permissions | Approved by | Risk | Action |
|---|---|---|---|---|
| FAke App | Mail.Read, Mail.Send, offline_access, openid | Test user | High | Blocked, deleted |
| Quiet App | Mail.Read | Lab admin, for their own account | High | Blocked, deleted |
| Habibi App Test | User.Read | Test user | Low | Blocked, deleted (lab cleanup) |

Audit log check: three `Remove service principal` rows, all Success, one for each app.
