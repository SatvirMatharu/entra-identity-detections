# Detection #2: device code sign-in

## The attack

The victim gets a phishing email. If the email filter misses it, everything after that looks normal. The attacker starts a sign-in themselves, so the code in the email is a real Microsoft code. The victim opens the real Microsoft page, types the code and does their own MFA. The attacker then gets the tokens, without ever knowing the password.

With those tokens the attacker can also register their own device and get a primary refresh token. That gives them longer access to services like SharePoint, Teams, Office 365 and Azure.

The page is real, the code is real and the MFA is real. The only red flag for the user is the email.

I ran only the sign-in part in my lab, not the device registration.

## The log

Every device code sign-in has `AuthenticationProtocol = deviceCode`. My test rows were in SigninLogs. I also read AADNonInteractiveUserSignInLogs, in case a row lands there.

![Device code sign-ins found (user names covered)](proof.png)

## The rule

```kql
let AllowedApp = datatable(AppDisplayName:string)["allowedAppBro"];
union withsource=Table SigninLogs, AADNonInteractiveUserSignInLogs
| where AuthenticationProtocol == "deviceCode"
| join kind=leftanti AllowedApp on AppDisplayName
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location,
    ResultType, ClientAppUsed, UserAgent, Table
```

- `AllowedApp`: a list of apps that are allowed to use device code. "allowedAppBro" is a placeholder.
- `union`: read both sign-in tables.
- `where`: keep only device code sign-ins.
- `leftanti`: throw away apps on the allowed list, keep the rest.
- `project`: show who, which app, from where, and whether it worked.

It runs every hour over the last hour. Account and IP address are mapped, so the incident shows both.

## Proof

I signed in with a device code as my test user. `Get-MgContext` showed `TokenCredentialType : DeviceCode`, so the sign-in really used a device code. The incident opened 52 minutes later, with the user and the IP address attached.

The incident, with the activity time and the time it was created (Toronto time):

![The incident the rule opened](incident-overview.png)

The user and the IP address attached to it (covered here):

![User and IP address attached to the incident](incident-entities.png)

Quiet test: I also signed in normally, without a device code. That sign-in did not raise an alert. Every alert from this rule pointed back to the device code sign-in.

## What it catches

- Device code sign-ins in both tables, interactive and non-interactive.
- Successful and failed tries. A failed try still tells me someone is trying.

## What it misses

- Any app on the allowed list. It is allowed for everyone, and device code phishing often uses real Microsoft apps. Allowing one app for one account is safer.
- Logs that arrive late. The rule runs every hour and looks back one hour. If a log takes too long to arrive, the rule can miss it completely.
- The hour between two runs. An attacker can already be working before the alert opens.

## Prevention

A Conditional Access policy that blocks the device code flow for all users, with one account excluded. In report-only mode it marked all 4 of my test sign-in events as "Report-only: Failure", so it would have blocked them.

The policy:

![The policy: all resources, device code flow, block, report-only](ca-policy-report-only.png)

The result:

![Policy result (user name covered)](ca-policy-result.png)

- **Why report-only first:** it shows who would be blocked without blocking anyone. Real users of device code, like meeting-room devices and command-line tools, show up here before they break.
- **Why exclude an account:** a wrong block policy can lock every admin out of the tenant. In a company, this should be an emergency (break-glass) account that nobody uses day to day, with an alert on every sign-in to it.
- **How to read the result:** Entra admin center → Sign-in logs → the sign-in → Report-only tab. "Failure" means the policy would have blocked it. "Not applied" means it did not match.

If an account is already hit: delete any device the attacker registered, revoke the sessions, then reset the password. A new password alone does not remove a registered device.
