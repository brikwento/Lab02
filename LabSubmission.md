[LabSubmission-2.md](https://github.com/user-attachments/files/35931812/LabSubmission-2.md)
# Lab02: Identity Management as Code with Terraform

Student: Bright Ntow  
Course: ITMS 564  
Semester: Fall 2026

## Q1. State is a secret

Three examples of secrets stored in the Terraform state for this lab are the administrator password, the internal service token and the certificate authority's private key. Terraform needs to keep track of these values so that resources that depend on them can continue using the same credentials during subsequent deployments. Marking an output as sensitive prevents it from being displayed in normal terminal output, but the value can still be stored in the state file.

The S3 state bucket uses AES-256 encryption, versioning, all four Block Public Access settings and bucket-owner-enforced ownership, which disables ACLs. The bucket policy denies requests that do not use TLS, and access is controlled through IAM. The lifecycle configuration expires noncurrent versions after 30 days and aborts incomplete multipart uploads after one day. The `use_lockfile` setting prevents two Terraform operations from modifying the same state at the same time. State locking helps maintain consistency, but it does not protect the confidentiality of the secrets on its own.

## Q2. What makes a subnet private?

What makes a subnet private is the absence of a direct route to an internet gateway. In the supplied version of `terraform/network.tf`, lines 39–43 (`aws_route.public_internet`) direct traffic destined for `0.0.0.0/0` to the internet gateway. Lines 51–55 (`aws_route.private_via_nat`) direct traffic from the private route table to the NAT instance's network interface instead. Lines 57–61 associate the subnets, including `public_a` and `private_a`, with the appropriate route table using `each.value.public`. Line 29 disables automatic public IP assignment. These line numbers refer to the original supplied source archive.

If the private default route were changed to point to the internet gateway, the private services would lose their intended NAT-based path to external services. This would not immediately make the existing instances accessible from the internet because they do not have public IP addresses and are still subject to the security group and network ACL rules. However, it would weaken the network design and could expose future instances that have public addresses. Existing private instances could also lose internet connectivity.

The NAT instance was used primarily to keep the lab cost down while allowing HTTPS access to public AWS APIs such as IAM. A managed NAT gateway is easier to maintain and scale, but it has hourly and data-processing charges. With a NAT instance, the administrator is responsible for patching, availability, capacity and forwarding rules. Interface endpoints offer private access to supported AWS services, but they also have costs and are not available for every service. For S3, the lab uses a gateway endpoint, which has no additional endpoint charge.

## Q3. Two firewalls

Rule 100 allows the administrator's IP address to connect on port 8443. Rule 105 then denies other sources from connecting to that port. The reason rule 105 is necessary is that port 8443 falls within the ephemeral port range of 1024–65535 allowed by rule 120. Without the earlier deny rule, traffic from an unauthorized address could match rule 120. Network ACLs evaluate rules in numerical order and use the first matching rule.

Unlike security groups, network ACLs are stateless. This means that return traffic must be explicitly allowed in the opposite direction. Security groups automatically allow responses to permitted connections because they are stateful. A network ACL can explicitly deny traffic at the subnet level, while a security group only supports allow rules. One advantage of security groups is that they can reference other security groups instead of relying solely on IP addresses and port numbers.

## Q4. One server, one role

Assigning a separate IAM role to each microservice limits the permissions available if one server is compromised. For instance, the dashboard only needs to read employee information, while the onboarding service needs permission to create users. If both services shared a role, a compromise of the dashboard could also expose the user-creation permissions.

In `terraform/policies/svc-onboarding.json.tftpl`, the `AttachOnlyTheMFAGuardPolicy` statement uses the `ArnEquals` condition with the `iam:PolicyARN` condition key. The permitted ARN is `arn:aws:iam::${account_id}:policy/nimbus/Nimbus-RequireMFA`. This restricts `iam:AttachUserPolicy` to the approved MFA policy for Nimbus users rather than allowing the service to attach AdministratorAccess. Another potential privilege escalation risk would be allowing the onboarding service to place a new user in an unrestricted privileged group. Restricting both the user path and the permitted groups is therefore important.

I tested the onboarding role using the IAM policy simulator. The attempt to attach AdministratorAccess returned `implicitDeny`, attaching the approved MFA policy returned `allowed`, and creating a login profile for the lab administrator returned `implicitDeny`. These were the results I expected based on the policy configuration.

## Q5. Layers between services

The network rules prevent unauthorized hosts from connecting directly to the private service ports. However, they cannot tell whether a request from an authorized host is legitimate. Mutual TLS provides another layer by requiring trusted certificate credentials and protecting the connection from interception or impersonation by an untrusted party. It would not prevent a compromised service from misusing its own valid certificate and private key.

The internal token is used to authenticate requests at the application level. A caller that has established a TLS connection but does not know the token should still be denied. The limitation is that a stolen token could be used by someone who also satisfies the other access requirements. The administrator's JWT adds user identity and authorization to the request. Verifying its signature and claims prevents someone from modifying the username or group membership without invalidating the token, but it does not prevent replay of a stolen token that has not expired.

The 72-hour certificate lifetime is sufficient for this lab and limits the period during which a compromised certificate and key can be used. In a production environment, I would also consider automated certificate renewal and a process for responding to compromised keys.

## Q6. Where should secrets live? (Explore)

AWS Systems Manager Parameter Store allows sensitive values to be stored as SecureString parameters encrypted using AWS KMS. Standard-tier parameters do not have an additional storage charge, although advanced parameters and higher throughput can incur charges. Access is controlled through IAM and KMS permissions, and relevant API activity can be reviewed through CloudTrail. One limitation is that secret rotation generally requires a separate process. In this lab, that process was handled by a rotation script. [2]

AWS Secrets Manager offers similar encryption and access controls, including resource policies and CloudTrail integration, but provides managed rotation for supported integrations and Lambda-based rotation for other secrets. Unlike standard-tier Parameter Store, Secrets Manager charges for secret storage and API calls, and rotation can introduce additional costs. For a production AWS application with credentials that need to be rotated regularly, I would prefer Secrets Manager over maintaining a custom rotation process for each application. [3]

HashiCorp Vault is another option, particularly where an organization operates across multiple cloud environments. It supports path-based policies, different authentication methods, dynamic credentials, leases and revocation. Its audit devices can record API requests and responses when enabled. The cost depends on whether Vault is self-managed or obtained as a managed service, as well as licensing, hosting and operational requirements. Vault offers flexibility, but it requires additional operational planning. [4]

Using a secrets management service does not automatically prevent Terraform from storing the secret in its state. If Terraform generates a value and passes it to a normal resource argument, that value may still be persisted in state. One way to avoid this is to generate and rotate the credentials outside Terraform and allow the application to retrieve them at runtime through its IAM role. Another option is to use ephemeral resources and write-only arguments where the Terraform provider supports them. These features allow sensitive values to be used without persisting them in state or plan files. [5]

## Q7. Anatomy of a JWT

A signed JWT consists of a header, a payload and a signature. The header identifies the signing algorithm and key, while the payload contains claims about the user and the token. The signature is used to verify authenticity and integrity. None of these three parts is encrypted in the token used in this lab. The header and payload are Base64url encoded and can be decoded by anyone who has the token.

The `verify_jwt` function in `app/common/cognito_auth.py` checks that the algorithm is RS256, verifies the signature against the Cognito public key and confirms that the issuer matches the configured user pool. It also requires the expiration, issue time, issuer and subject claims, checks expiration, verifies that `token_use` is `access`, matches the `client_id` to the configured application client and checks that the user belongs to the `admins` group. Restricting the algorithm prevents unsigned tokens or tokens using inappropriate signing algorithms from being accepted. Checking the issuer and client ID helps prevent tokens issued for a different user pool or application from being used here.

During H3, I decoded the administrator's token and confirmed that it used RS256 and included the `admins` group. The genuine token verified successfully for `admin`. I then modified the username in the payload without changing the signature. The verification returned `InvalidSignatureError`. This showed that the original signature was no longer valid after the payload was changed. The experiment tested signature verification specifically; it did not independently test every authorization check in the application.

## Q8. The limits of a bearer token (Explore)

One concern with bearer tokens is that possession of a valid token is enough to use it. An application that verifies a JWT locally may continue accepting it after the user has signed out or been removed, provided the signature remains valid and the token has not expired. Revoking a token in Cognito does not automatically make an independent JWT verification library reject it. The 30-minute access-token lifetime reduces the amount of time a stolen token can be used, but it is not an immediate revocation mechanism. A production system handling sensitive operations could also check session status or maintain a revocation mechanism. [6]

The `USER_PASSWORD_AUTH` flow used in this lab requires the application to collect the administrator's username and password and send them directly to Cognito. Cognito then handles the MFA challenge and issues the tokens. This approach works for the lab, but the application itself still handles the administrator's password.

With the OAuth 2.0 authorization code flow and PKCE, the user is redirected to Cognito's hosted UI (managed login) to authenticate. The application receives an authorization code and exchanges it for tokens using a code verifier associated with the original challenge. PKCE helps prevent another party from redeeming an intercepted authorization code. I would choose this approach in production because the application would not have to collect or process the user's password directly. I would also use MFA, validated redirect URIs, state protection, secure session handling and short token lifetimes. [7]

## Q9. Plan, drift and immutable servers

The initial successful full Terraform plan showed 163 resources to add. I encountered several IAM permission and configuration errors during deployment, so I had to run Terraform apply more than once. After the final successful apply, the command `terraform state list | wc -l` returned 169 entries. This includes data sources and should not be confused with the number of newly created AWS resources.

In a Terraform plan, `+` means a resource will be created, `~` means it will be updated in place, and `-/+` means it will be destroyed and replaced. In this lab, the application is packaged as a ZIP file and identified using a SHA-256 hash. A change to the application changes the hash, the S3 object key and the instance user data. The instance module has `user_data_replace_on_change = true`, so Terraform replaces the affected instances instead of updating the application on the existing servers. This helps maintain a consistent and reproducible deployment.

For the drift exercise in G7, I manually changed the managed security group ingress rule from my authorized /32 address to `192.0.2.1/32`, an address reserved for documentation. I used this restricted address rather than allowing access from the public internet. When I ran Terraform plan, it refreshed the actual resource configuration and compared it with the declared configuration. The result was `0 to add, 1 to change, 0 to destroy`. Applying the plan restored the original rule, and I confirmed a `ModifySecurityGroupRules` event in CloudTrail under the lab user.

A rule added manually as a separate security group rule may not show up in this plan because Terraform manages the individual rule resources declared in its configuration and tracked in state. An additional inventory or compliance check would be needed to identify unmanaged rules.

## Q10. Prove it, then reflect (Explore)

I installed the Session Manager plugin and attempted to connect to the web instance for H2. However, AWS returned `AccessDeniedException` because the lab user lacked effective `ssm:StartSession` permission for the `SSM-SessionManagerRunShell` document. I tried again and received the same error. As a result, I could not execute the three dashboard requests or the IAM, S3 and metadata tests from inside the web instance.

Based on the lab configuration, the first request, without a client certificate, should fail during the TLS handshake before an HTTP response is returned. The second request, with a certificate but no internal token, should be rejected by the internal-token check with HTTP 401. The third request, with both a certificate and an internal token but no administrator JWT, should be rejected by JWT verification with HTTP 401. The web instance's IAM role should deny IAM user listing and unrestricted S3 bucket listing, although it has limited access to the application artifact. An IMDS request without a token should return HTTP 401. These are expected results, not results I was able to observe during H2.

IMDSv2 requires a session token obtained through an HTTP PUT request before instance metadata can be accessed. A hop limit of one restricts how far the token response can travel and helps reduce exposure to certain proxy-based and server-side request forgery attacks. It does not eliminate all SSRF risks, especially if an attacker can already execute code on the instance. Session Manager allows administrators to connect through IAM without opening an inbound SSH port or distributing SSH keys. CloudTrail can record the identity of the AWS principal and session API activity. When configured, Session Manager can also send interactive shell input and output to CloudWatch Logs or S3. Traditional SSH does not automatically provide the same centralized AWS identity and session records, although separate auditing can be configured. Session Manager does not log the contents of SSH-tunneled or port-forwarded sessions. [8–9]

I was able to complete several other security checks. The HTTPS request returned 200, the plain HTTP request failed, and the application returned the expected security headers. Ports 22, 5001 and 8080 were unreachable, and the three private application servers had no public IP addresses. I also confirmed that the S3 data bucket had Block Public Access, AES-256 encryption and versioning enabled. CloudWatch returned rejected network traffic records, but I could not isolate the specific port-probe records or obtain matching login-failure records.

The internal token rotation script ran successfully, and both token parameters showed version 2 afterward. When I attempted to reopen the Nimbus console, it was unreachable, and the EC2 instance query returned no instances in the configured region. This was consistent with the lab's automatic termination setting. I could not verify service availability after rotation, complete the login lockout test or perform the planned incident-response offboarding exercise. I have not reported those tests as successful.

At the end of the lab, Terraform reported that 158 resources had been destroyed from the main configuration and seven from the bootstrap configuration. My subsequent checks returned no Nimbus users, no running EC2 instances and no Lab02-tagged security groups in us-east-2. I also removed the temporary inline IAM policies and detached the temporary managed policies added during troubleshooting. The detached policy definitions may still exist. These were the cleanup checks I performed; I did not independently verify every possible resource in the AWS account.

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
