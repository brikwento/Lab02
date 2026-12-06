# Lab02: Identity Management as Code with Terraform

**Student:** Bright Ntow  
**Course:** Cloud Security  
**Semester:** Fall 2026

## Q1. State is a secret

Three secrets stored in this lab's Terraform state are the generated administrator password, the shared internal service token, and the certificate authority's private key. Terraform retains generated values so it can maintain consistent resource configurations across runs, supply dependent resources with the same values, and avoid unnecessarily regenerating credentials. Marking an output as sensitive hides it from normal terminal output but does not remove it from state.

The bootstrap configuration protects the S3 state bucket through AES-256 server-side encryption, all four Block Public Access settings, bucket-owner-enforced ownership (which disables ACLs), versioning, a bucket policy denying non-TLS requests, and IAM-controlled access. Lifecycle rules expire noncurrent versions after 30 days and abort incomplete multipart uploads after one day. The S3 backend uses `use_lockfile` to prevent concurrent Terraform operations from writing conflicting changes to the same state. This is a concurrency control, not a replacement for encryption or access control.

## Q2. What makes a subnet private?

A subnet is private when its route table does not provide a direct route to an internet gateway. In the supplied `terraform/network.tf`, lines 39–43 define `aws_route.public_internet`, which sends `0.0.0.0/0` to the internet gateway. Lines 51–55 define `aws_route.private_via_nat`, which sends the default route to the NAT instance's network interface. Lines 57–61 associate each subnet, including `public_a` and `private_a`, with its corresponding route table based on `each.value.public`. Line 29 also disables automatic public IP assignment for subnets. These line numbers refer to the supplied source archive.

Replacing the private default route with a direct internet gateway route would remove the intended NAT-mediated egress path. The private instances would not automatically become publicly reachable because they have no public IPv4 addresses and are still protected by security groups and network ACLs. However, the change would undermine the intended isolation and could expose future resources with public addresses. It could also interrupt IPv4 internet connectivity for the existing private instances.

The lab uses a NAT instance to reduce cost and provide HTTPS-only forwarding for access to public AWS APIs, including IAM. A managed NAT gateway requires less maintenance and offers better managed availability and scaling, but incurs hourly and data-processing charges. A NAT instance can be inexpensive for a small lab, although patching, forwarding rules, capacity and availability remain the administrator's responsibility. Interface endpoints provide private connectivity to supported services and can have endpoint policies, but incur endpoint and data-processing charges and do not replace internet access to services without suitable endpoints. The lab uses a free S3 gateway endpoint for S3 access.

## Q3. Two firewalls

Rule 100 of the public network ACL allows TCP 8443 from the administrator's address. Rule 105 explicitly denies other sources on that port before rule 120 permits ephemeral ports 1024–65535. Since 8443 falls within that range, omitting rule 105 would allow traffic that should have been rejected to match the broader rule 120. Network ACLs evaluate rules in ascending numerical order and stop at the first match.

Network ACLs are stateless, so return traffic needs an explicit rule in the opposite direction. Security groups are stateful and automatically permit responses to allowed connections. A network ACL can explicitly deny traffic across an entire subnet, whereas a security group cannot contain deny rules. A security group can reference another security group as the source or destination, allowing access based on resource membership rather than just IP addresses and ports; a network ACL cannot do this.

## Q4. One server, one role

Giving each microservice its own IAM role reduces the blast radius if one service is compromised. For example, the dashboard needs read access, while onboarding creates users and offboarding removes access. A shared role would give a compromised read-only service access to permissions needed by the other services.

In `terraform/policies/svc-onboarding.json.tftpl`, the statement `AttachOnlyTheMFAGuardPolicy` permits `iam:AttachUserPolicy` on Nimbus users only when the `ArnEquals` condition for `iam:PolicyARN` matches `arn:aws:iam::${account_id}:policy/nimbus/Nimbus-RequireMFA`. This prevents the role from using that permission to attach AdministratorAccess. A careless user-creation policy could still allow privilege escalation by permitting the service to add a newly created user to an unrestricted privileged group. Both the user path and permitted group membership therefore need to be restricted.

My IAM policy simulations returned `implicitDeny` for attaching AdministratorAccess, `allowed` for attaching the approved MFA policy, and `implicitDeny` for creating a login profile on the lab administrator account. These results were consistent with the intended restrictions.

## Q5. Layers between services

The network rules limit which hosts can reach the private service ports. They stop direct access from unauthorized network locations, but cannot determine whether a request from an allowed host is legitimate. Mutual TLS authenticates the communicating services and protects the connection against interception or impersonation by a party without trusted certificate credentials. It does not prevent misuse by a compromised service with its valid certificate and key.

The internal token adds application-level authentication and rejects callers that do not know the shared secret, even when they can establish TLS. It cannot distinguish legitimate use from misuse of a stolen token. The admin JWT establishes the identity and authorization of the signed-in administrator. Signature and claim verification prevent unauthorized modification of identity or group claims, but cannot by themselves prevent replay of a stolen, unexpired bearer token.

The certificates have a 72-hour lifetime because this is a short-lived lab. A short lifetime limits how long stolen certificate credentials can remain useful and reduces reliance on long-lived keys. Production environments would also need automated renewal, monitoring and a plan for responding to key compromise.

## Q6. Where should secrets live? (Explore)

AWS Systems Manager Parameter Store supports SecureString parameters encrypted with AWS KMS. Standard-tier storage has no additional parameter charge, while advanced parameters and higher throughput can incur charges. IAM and KMS permissions control access, and CloudTrail records relevant API activity. Rotation generally requires a separate process, such as the script used in this lab.

AWS Secrets Manager also uses KMS encryption and IAM authorization, supports resource policies, and integrates with CloudTrail. It provides managed rotation for supported integrations and Lambda-based rotation for other secrets. It charges for stored secrets and API calls, with possible additional rotation costs. I would use it for production AWS credentials that require automatic rotation rather than implement a custom rotation process for every application.

HashiCorp Vault supports path-based access policies, multiple authentication methods, short-lived dynamic credentials, leases and revocation. Its audit devices can record API requests and responses when enabled. Vault can be self-managed or obtained as a managed service; the cost depends on licensing, hosting and operational requirements. It can be useful for organizations operating across multiple clouds, but requires more operational planning than an AWS-native service.

Terraform-generated secrets remain exposed to readers of the state because Terraform persists ordinary resource attributes even when their output is marked sensitive. Two ways to reduce that exposure are to generate and rotate secrets outside Terraform and have workloads retrieve them at runtime using IAM roles, or to use Terraform ephemeral resources and provider-supported write-only arguments so secret values are not persisted in state or plans. The second option depends on the resource and provider supporting those features. [2–5]

## Q7. Anatomy of a JWT

A signed JWT contains a header, payload and signature. The header specifies the algorithm and key identifier, the payload contains claims, and the signature protects the integrity and authenticity of those values. None of these three parts is encrypted in the signed JWT used in this lab. Base64url encoding is not encryption.

The `verify_jwt` function in `app/common/cognito_auth.py` restricts the algorithm to RS256, verifies the signature with the Cognito public key, checks the issuer against the configured user pool, requires the expected claims including expiration, issue time, issuer and subject, and checks that the token has not expired. It also requires `token_use` to be `access`, matches `client_id` to the configured application client and checks membership in the `admins` group. Restricting the algorithm prevents acceptance of unsigned tokens or inappropriate signing algorithms. Checking the issuer and client ID prevents tokens intended for another user pool or application from being accepted.

In H3, my decoded token used RS256 and contained the `admins` group. The genuine token verified for `admin`. After changing the username in the payload while retaining the original signature, the verification returned `InvalidSignatureError`. This demonstrated that modifying the signed claims invalidates the signature. The standalone H3 test demonstrated signature verification, not every authorization check in the application.

## Q8. The limits of a bearer token (Explore)

A bearer token can be used by whoever possesses it. A service that verifies a JWT locally using its signature and expiration may continue to accept it even after the associated user has signed out or been removed. Cognito revocation does not automatically cause an independent JWT library to reject an otherwise valid token. The 30-minute access-token lifetime limits the remaining window for misuse, but does not provide immediate revocation. For sensitive operations, a production application could supplement short lifetimes with session-state checks or a revocation mechanism.

The lab uses `USER_PASSWORD_AUTH`, where the application collects the administrator's credentials and submits them directly to Cognito. Cognito handles the MFA challenge and returns signed tokens. This is straightforward for a small controlled application, but the application still handles the user's password.

With the OAuth 2.0 authorization code flow and PKCE, the browser redirects the user to Cognito's hosted UI (managed login). After authentication, the application receives an authorization code and exchanges it for tokens using a code verifier linked to the original code challenge. PKCE helps prevent an intercepted authorization code from being redeemed by another party. The application does not need to collect the user's password. For production I would use authorization code with PKCE and managed login, together with validated redirect URIs, state protection, MFA, secure session handling and short-lived access tokens. [6–7]

## Q9. Plan, drift and immutable servers

My initial successful full plan showed 163 resources to add. Deployment required multiple applies because of IAM permission and configuration errors. After the final successful apply, `terraform state list | wc -l` returned 169 state entries. This count includes data sources, so it should not be interpreted as 169 newly created AWS resources.

In a Terraform plan, `+` means create, `~` means update in place, and `-/+` means destroy and replace. The application is delivered as a ZIP artifact named using its SHA-256 hash. Changing the application changes the hash, object key and instance user data. Because the instance module sets `user_data_replace_on_change = true`, Terraform plans to replace the affected servers rather than patch them. This makes code delivery more reproducible.

For G7, I manually changed the managed web security group ingress rule from my authorized /32 address to the documentation-only address `192.0.2.1/32`. I used a restricted address instead of opening the console to the public internet. Terraform refreshed the live resource configuration and identified the difference from the declared configuration. The plan showed `0 to add, 1 to change, 0 to destroy`. Applying the plan restored the original rule, and CloudTrail recorded a `ModifySecurityGroupRules` event under the lab user. A new standalone security group rule created manually would not necessarily appear in this plan because Terraform tracks the individual rule resources declared in its configuration and state. A separate inventory or compliance check would be needed to find unmanaged rules.

## Q10. Prove it, then reflect (Explore)

I installed the Session Manager plugin and attempted to open a session on the web instance for H2. AWS returned `AccessDeniedException` because my lab user did not have effective `ssm:StartSession` permission for the `SSM-SessionManagerRunShell` document. A second attempt returned the same error. Therefore, I could not observe the three internal dashboard requests or the web-instance IAM, S3 and metadata commands. The following are expected outcomes based on the lab configuration and application code, not observed test results.

Without a client certificate, the TLS handshake should fail before an HTTP response is returned. With a valid certificate but without the internal token, the application should return HTTP 401 through its internal-token check. With the certificate and token but no admin JWT, JWT verification should reject the request with HTTP 401. The web instance's role should deny IAM user listing and unrestricted S3 bucket listing, and an unauthenticated IMDS request should return HTTP 401. The role's permitted S3 artifact access is not the same as unrestricted S3 access.

IMDSv2 requires a session token obtained using an HTTP PUT request before metadata can be retrieved. A hop limit of one limits how far the token response can travel and provides additional protection against some proxy-based and server-side request forgery attacks. It does not eliminate all SSRF risks or protect against arbitrary code already running on the instance. Session Manager provides IAM-controlled access without opening inbound SSH ports or distributing SSH keys. CloudTrail can record the AWS principal and session API activity, and native interactive shell input and output can be sent to CloudWatch Logs or S3 if session logging is configured. Ordinary SSH does not automatically provide that centralized AWS identity and session transcript, although equivalent auditing can be configured separately. Session Manager does not capture SSH-tunneled or port-forwarded session contents. [8–9]

Other security tests that I was able to perform showed HTTPS 200, no successful plain HTTP response, security response headers, unreachable ports 22, 5001 and 8080, and no public IP addresses for the three private application servers. S3 Block Public Access, AES-256 encryption and versioning were enabled. CloudWatch returned rejected flow records, but I did not isolate the specific probe records or obtain matching login-failure records. The token-rotation script advanced both internal token parameters to version 2. Afterward, the console was unreachable and no EC2 instances were returned in the configured region, consistent with the lab's automatic termination setting. I could not verify post-rotation availability, complete the login lockout or finish the planned incident-response offboarding exercise. I did not treat those tests as passed.

For cleanup, Terraform reported 158 resources destroyed from the main configuration and seven from the bootstrap configuration. The subsequent checks returned no Nimbus users or running EC2 instances, and no Lab02-tagged security groups in us-east-2. Temporary inline IAM policies were removed and temporary managed policies were detached; the detached policy definitions may remain. These results document the cleanup performed, rather than an assertion that every possible account resource was independently verified.

## References

1. Course materials. (2026). *Lab02: Identity Management as Code with Terraform* (instruction manual, detailed walkthrough and supplied Lab02 source archive).
2. Amazon Web Services. (n.d.). *AWS Systems Manager Parameter Store*. https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html
3. Amazon Web Services. (n.d.). *What is AWS Secrets Manager?* https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html
4. HashiCorp. (n.d.). *How Vault works*. https://developer.hashicorp.com/vault/docs/about-vault/how-vault-works ; *Audit devices*. https://developer.hashicorp.com/vault/docs/audit
5. HashiCorp. (n.d.). *Manage sensitive data in your configuration*. https://developer.hashicorp.com/terraform/language/manage-sensitive-data
6. Amazon Web Services. (n.d.). *Ending user sessions with token revocation*. https://docs.aws.amazon.com/cognito/latest/developerguide/token-revocation.html
7. Amazon Web Services. (n.d.). *Using PKCE in authorization code grants*. https://docs.aws.amazon.com/cognito/latest/developerguide/using-pkce-in-authorization-code.html
8. Amazon Web Services. (n.d.). *Use the Instance Metadata Service to access instance metadata*. https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
9. Amazon Web Services. (n.d.). *AWS Systems Manager Session Manager*. https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html
