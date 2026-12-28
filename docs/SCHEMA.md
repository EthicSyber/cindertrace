<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/schema.svg" alt="cindertrace: Tables and columns" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Defender table reference

Every table and column cindertrace knows, generated from `schema/data/defender.json` by
`scripts/make_reference.py`. Refresh the JSON from a live tenant with `cindertrace schema pull`.

Import a table with `from cindertrace.schema.defender import DeviceProcessEvents`; columns are
attributes (`DeviceProcessEvents.FileName`).

23 tables, 833 columns.

- [AgentsInfo](#agentsinfo) (35 columns)
- [AlertEvidence](#alertevidence) (43 columns)
- [AlertInfo](#alertinfo) (9 columns)
- [CloudAppEvents](#cloudappevents) (36 columns)
- [DeviceEvents](#deviceevents) (65 columns)
- [DeviceFileCertificateInfo](#devicefilecertificateinfo) (18 columns)
- [DeviceFileEvents](#devicefileevents) (58 columns)
- [DeviceImageLoadEvents](#deviceimageloadevents) (42 columns)
- [DeviceInfo](#deviceinfo) (52 columns)
- [DeviceLogonEvents](#devicelogonevents) (49 columns)
- [DeviceNetworkEvents](#devicenetworkevents) (45 columns)
- [DeviceNetworkInfo](#devicenetworkinfo) (16 columns)
- [DeviceProcessEvents](#deviceprocessevents) (68 columns)
- [DeviceRegistryEvents](#deviceregistryevents) (43 columns)
- [EmailAttachmentInfo](#emailattachmentinfo) (17 columns)
- [EmailEvents](#emailevents) (52 columns)
- [EmailPostDeliveryEvents](#emailpostdeliveryevents) (16 columns)
- [EmailUrlInfo](#emailurlinfo) (8 columns)
- [EntraIdSignInEvents](#entraidsigninevents) (48 columns)
- [EntraIdSpnSignInEvents](#entraidspnsigninevents) (24 columns)
- [IdentityInfo](#identityinfo) (46 columns)
- [IdentityLogonEvents](#identitylogonevents) (28 columns)
- [UrlClickEvents](#urlclickevents) (15 columns)

## AgentsInfo

AI agents and their properties from various platforms.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `AgentId` | string |
| `AgentName` | string |
| `Platform` | string |
| `AgentDescription` | string |
| `Version` | string |
| `SourceAgentId` | string |
| `EntraAgentId` | string |
| `EntraBlueprintId` | string |
| `ToolsAuthenticationType` | dynamic |
| `Permissions` | dynamic |
| `PublishedStatus` | string |
| `LifecycleStatus` | string |
| `Availability` | string |
| `CreatedDateTime` | datetime |
| `LastPublishedDateTime` | datetime |
| `LastUpdatedDateTime` | datetime |
| `Owners` | dynamic |
| `SharedWith` | dynamic |
| `InstanceCount` | int |
| `Instructions` | string |
| `Model` | string |
| `Channels` | dynamic |
| `Capabilities` | dynamic |
| `DeclaredDataSources` | dynamic |
| `DeclaredTools` | dynamic |
| `McpServers` | dynamic |
| `Skills` | dynamic |
| `ConnectedAgents` | dynamic |
| `Memory` | dynamic |
| `Triggers` | dynamic |
| `Guardrails` | dynamic |
| `Endpoints` | dynamic |
| `ObservabilityId` | dynamic |
| `RawAgentInfo` | dynamic |

## AlertEvidence

Files, IPs, URLs, users and devices associated with alerts.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `AlertId` | string |
| `Title` | string |
| `Categories` | string |
| `AttackTechniques` | string |
| `ServiceSource` | string |
| `DetectionSource` | string |
| `EntityType` | string |
| `EvidenceRole` | string |
| `EvidenceDirection` | string |
| `FileName` | string |
| `FolderPath` | string |
| `SHA1` | string |
| `SHA256` | string |
| `FileSize` | long |
| `ThreatFamily` | string |
| `RemoteIP` | string |
| `RemoteUrl` | string |
| `AccountName` | string |
| `AccountDomain` | string |
| `AccountSid` | string |
| `AccountObjectId` | string |
| `AccountUpn` | string |
| `DeviceId` | string |
| `DeviceName` | string |
| `LocalIP` | string |
| `NetworkMessageId` | string |
| `EmailSubject` | string |
| `Application` | string |
| `ApplicationId` | int |
| `OAuthApplicationId` | string |
| `ProcessCommandLine` | string |
| `AdditionalFields` | string |
| `RegistryKey` | string |
| `RegistryValueName` | string |
| `RegistryValueData` | string |
| `Severity` | string |
| `CloudPlatform` | string |
| `CloudResource` | string |
| `ResourceID` | string |
| `ResourceType` | string |
| `SubscriptionId` | string |
| `SentinelWorkspaceIds` | string |

## AlertInfo

Alerts from Defender XDR services.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `AlertId` | string |
| `Title` | string |
| `Category` | string |
| `Severity` | string |
| `ServiceSource` | string |
| `DetectionSource` | string |
| `AttackTechniques` | string |
| `SentinelWorkspaceIds` | string |

## CloudAppEvents

Activity in cloud apps and services (Defender for Cloud Apps).

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `ActionType` | string |
| `Application` | string |
| `ApplicationId` | int |
| `AccountObjectId` | string |
| `AccountId` | string |
| `AccountDisplayName` | string |
| `IsAdminOperation` | bool |
| `DeviceType` | string |
| `OSPlatform` | string |
| `IPAddress` | string |
| `IsAnonymousProxy` | bool |
| `CountryCode` | string |
| `City` | string |
| `ISP` | string |
| `UserAgent` | string |
| `ActivityType` | string |
| `ActivityObjects` | dynamic |
| `ObjectName` | string |
| `ObjectType` | string |
| `ObjectId` | string |
| `ReportId` | string |
| `AccountType` | string |
| `IsExternalUser` | bool |
| `IsImpersonated` | bool |
| `IPTags` | dynamic |
| `IPCategory` | string |
| `UserAgentTags` | dynamic |
| `RawEventData` | dynamic |
| `AdditionalFields` | dynamic |
| `AuditSource` | string |
| `SessionData` | dynamic |
| `OAuthAppId` | string |
| `AppInstanceId` | int |
| `LastSeenForUser` | dynamic |
| `UncommonForUser` | dynamic |

## DeviceEvents

Security-control and other miscellaneous endpoint events (Defender AV, exploit protection, ASR).

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `FileName` | string |
| `FolderPath` | string |
| `SHA1` | string |
| `SHA256` | string |
| `MD5` | string |
| `FileSize` | long |
| `AccountDomain` | string |
| `AccountName` | string |
| `AccountSid` | string |
| `RemoteUrl` | string |
| `RemoteDeviceName` | string |
| `ProcessId` | long |
| `ProcessCommandLine` | string |
| `ProcessCreationTime` | datetime |
| `ProcessTokenElevation` | string |
| `LogonId` | long |
| `RegistryKey` | string |
| `RegistryValueName` | string |
| `RegistryValueData` | string |
| `RemoteIP` | string |
| `RemotePort` | int |
| `LocalIP` | string |
| `LocalPort` | int |
| `FileOriginUrl` | string |
| `FileOriginIP` | string |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `ReportId` | long |
| `AppGuardContainerId` | string |
| `AdditionalFields` | dynamic |
| `CreatedProcessSessionId` | long |
| `IsProcessRemoteSession` | bool |
| `ProcessRemoteSessionDeviceName` | string |
| `ProcessRemoteSessionIP` | string |
| `InitiatingProcessLogonId` | long |

## DeviceFileCertificateInfo

Certificate information of signed files.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `SHA1` | string |
| `IsSigned` | bool |
| `SignatureType` | string |
| `Signer` | string |
| `SignerHash` | string |
| `Issuer` | string |
| `IssuerHash` | string |
| `CertificateSerialNumber` | string |
| `CrlDistributionPointUrls` | string |
| `CertificateCreationTime` | datetime |
| `CertificateExpirationTime` | datetime |
| `CertificateCountersignatureTime` | datetime |
| `IsTrusted` | bool |
| `IsRootSignerMicrosoft` | bool |
| `ReportId` | long |

## DeviceFileEvents

File creation, modification, rename and deletion on endpoints.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `FileName` | string |
| `FolderPath` | string |
| `SHA1` | string |
| `SHA256` | string |
| `MD5` | string |
| `FileOriginUrl` | string |
| `FileOriginReferrerUrl` | string |
| `FileOriginIP` | string |
| `PreviousFolderPath` | string |
| `PreviousFileName` | string |
| `FileSize` | long |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `RequestProtocol` | string |
| `RequestSourceIP` | string |
| `RequestSourcePort` | int |
| `RequestAccountName` | string |
| `RequestAccountDomain` | string |
| `RequestAccountSid` | string |
| `ShareName` | string |
| `SensitivityLabel` | string |
| `SensitivitySubLabel` | string |
| `IsAzureInfoProtectionApplied` | bool |
| `ReportId` | long |
| `AdditionalFields` | dynamic |
| `AppGuardContainerId` | string |

## DeviceImageLoadEvents

DLL loading events.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `FileName` | string |
| `FolderPath` | string |
| `SHA1` | string |
| `SHA256` | string |
| `MD5` | string |
| `FileSize` | long |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `ReportId` | long |
| `AppGuardContainerId` | string |

## DeviceInfo

Machine information, including OS details.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ClientVersion` | string |
| `PublicIP` | string |
| `OSArchitecture` | string |
| `OSPlatform` | string |
| `OSBuild` | long |
| `IsAzureADJoined` | bool |
| `JoinType` | string |
| `AadDeviceId` | string |
| `LoggedOnUsers` | dynamic |
| `RegistryDeviceTag` | string |
| `OSVersion` | string |
| `MachineGroup` | string |
| `ReportId` | long |
| `OnboardingStatus` | string |
| `AdditionalFields` | dynamic |
| `DeviceCategory` | string |
| `DeviceType` | string |
| `DeviceSubtype` | string |
| `Model` | string |
| `Vendor` | string |
| `OSDistribution` | string |
| `OSVersionInfo` | string |
| `MergedDeviceIds` | string |
| `MergedToDeviceId` | string |
| `SensorHealthState` | string |
| `IsExcluded` | bool |
| `ExclusionReason` | string |
| `AssetValue` | string |
| `ExposureLevel` | string |
| `IsInternetFacing` | bool |
| `DeviceManualTags` | dynamic |
| `DeviceDynamicTags` | dynamic |
| `HardwareUuid` | string |
| `CloudPlatforms` | dynamic |
| `AzureVmId` | string |
| `AzureResourceId` | string |
| `AzureVmSubscriptionId` | string |
| `GcpFullResourceName` | string |
| `AwsResourceName` | string |
| `IsTransient` | bool |
| `OsBuildRevision` | string |
| `HostDeviceId` | string |
| `MitigationStatus` | dynamic |
| `ConnectivityType` | string |
| `DiscoverySources` | dynamic |
| `DeviceRoles` | string |
| `DlpInfo` | string |
| `FirmwareVersions` | string |
| `RestrictedDeviceSecurityOperations` | string |

## DeviceLogonEvents

Sign-ins and other authentication events on devices.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `LogonType` | string |
| `AccountDomain` | string |
| `AccountName` | string |
| `AccountSid` | string |
| `Protocol` | string |
| `FailureReason` | string |
| `IsLocalAdmin` | bool |
| `LogonId` | long |
| `RemoteDeviceName` | string |
| `RemoteIP` | string |
| `RemoteIPType` | string |
| `RemotePort` | int |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `ReportId` | long |
| `AppGuardContainerId` | string |
| `AdditionalFields` | dynamic |

## DeviceNetworkEvents

Network connections and related events.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `RemoteIP` | string |
| `RemotePort` | int |
| `RemoteUrl` | string |
| `LocalIP` | string |
| `LocalPort` | int |
| `Protocol` | string |
| `LocalIPType` | string |
| `RemoteIPType` | string |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `ReportId` | long |
| `AppGuardContainerId` | string |
| `AdditionalFields` | dynamic |

## DeviceNetworkInfo

Network properties of devices: adapters, IPs, MACs, DNS.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `NetworkAdapterName` | string |
| `MacAddress` | string |
| `NetworkAdapterType` | string |
| `NetworkAdapterStatus` | string |
| `TunnelType` | string |
| `ConnectedNetworks` | dynamic |
| `DnsAddresses` | dynamic |
| `IPv4Dhcp` | string |
| `IPv6Dhcp` | string |
| `DefaultGateways` | dynamic |
| `IPAddresses` | dynamic |
| `ReportId` | long |
| `NetworkAdapterVendor` | string |

## DeviceProcessEvents

Process creation and related events.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `FileName` | string |
| `FolderPath` | string |
| `SHA1` | string |
| `SHA256` | string |
| `MD5` | string |
| `FileSize` | long |
| `ProcessVersionInfoCompanyName` | string |
| `ProcessVersionInfoProductName` | string |
| `ProcessVersionInfoProductVersion` | string |
| `ProcessVersionInfoInternalFileName` | string |
| `ProcessVersionInfoOriginalFileName` | string |
| `ProcessVersionInfoFileDescription` | string |
| `ProcessId` | long |
| `ProcessCommandLine` | string |
| `ProcessIntegrityLevel` | string |
| `ProcessTokenElevation` | string |
| `ProcessCreationTime` | datetime |
| `AccountDomain` | string |
| `AccountName` | string |
| `AccountSid` | string |
| `AccountUpn` | string |
| `AccountObjectId` | string |
| `LogonId` | long |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `InitiatingProcessLogonId` | long |
| `InitiatingProcessSignerType` | string |
| `InitiatingProcessSignatureStatus` | string |
| `ReportId` | long |
| `AppGuardContainerId` | string |
| `AdditionalFields` | dynamic |
| `CreatedProcessSessionId` | long |
| `IsProcessRemoteSession` | bool |
| `ProcessRemoteSessionDeviceName` | string |
| `ProcessRemoteSessionIP` | string |
| `ProcessUniqueId` | long |

## DeviceRegistryEvents

Creation and modification of registry entries.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `DeviceId` | string |
| `DeviceName` | string |
| `ActionType` | string |
| `RegistryKey` | string |
| `RegistryValueType` | string |
| `RegistryValueName` | string |
| `RegistryValueData` | string |
| `PreviousRegistryKey` | string |
| `PreviousRegistryValueName` | string |
| `PreviousRegistryValueData` | string |
| `InitiatingProcessAccountDomain` | string |
| `InitiatingProcessAccountName` | string |
| `InitiatingProcessAccountSid` | string |
| `InitiatingProcessAccountUpn` | string |
| `InitiatingProcessAccountObjectId` | string |
| `InitiatingProcessMD5` | string |
| `InitiatingProcessSHA1` | string |
| `InitiatingProcessSHA256` | string |
| `InitiatingProcessFileName` | string |
| `InitiatingProcessFileSize` | long |
| `InitiatingProcessFolderPath` | string |
| `InitiatingProcessId` | long |
| `InitiatingProcessCommandLine` | string |
| `InitiatingProcessCreationTime` | datetime |
| `InitiatingProcessIntegrityLevel` | string |
| `InitiatingProcessTokenElevation` | string |
| `InitiatingProcessParentId` | long |
| `InitiatingProcessParentFileName` | string |
| `InitiatingProcessParentCreationTime` | datetime |
| `InitiatingProcessVersionInfoCompanyName` | string |
| `InitiatingProcessVersionInfoProductName` | string |
| `InitiatingProcessVersionInfoProductVersion` | string |
| `InitiatingProcessVersionInfoInternalFileName` | string |
| `InitiatingProcessVersionInfoOriginalFileName` | string |
| `InitiatingProcessVersionInfoFileDescription` | string |
| `InitiatingProcessSessionId` | long |
| `IsInitiatingProcessRemoteSession` | bool |
| `InitiatingProcessRemoteSessionDeviceName` | string |
| `InitiatingProcessRemoteSessionIP` | string |
| `InitiatingProcessUniqueId` | long |
| `ReportId` | long |
| `AppGuardContainerId` | string |

## EmailAttachmentInfo

Files attached to emails.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `NetworkMessageId` | string |
| `SenderFromAddress` | string |
| `SenderDisplayName` | string |
| `SenderObjectId` | string |
| `RecipientEmailAddress` | string |
| `RecipientObjectId` | string |
| `FileName` | string |
| `FileType` | string |
| `SHA256` | string |
| `FileSize` | long |
| `ThreatTypes` | string |
| `ThreatNames` | string |
| `DetectionMethods` | string |
| `ReportId` | string |
| `FileExtension` | string |
| `AdditionalFields` | string |

## EmailEvents

Microsoft 365 email delivery and blocking events.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `NetworkMessageId` | string |
| `InternetMessageId` | string |
| `SenderMailFromAddress` | string |
| `SenderFromAddress` | string |
| `SenderDisplayName` | string |
| `SenderObjectId` | string |
| `SenderMailFromDomain` | string |
| `SenderFromDomain` | string |
| `SenderIPv4` | string |
| `SenderIPv6` | string |
| `RecipientEmailAddress` | string |
| `RecipientObjectId` | string |
| `Subject` | string |
| `EmailClusterId` | long |
| `EmailDirection` | string |
| `DeliveryAction` | string |
| `DeliveryLocation` | string |
| `ThreatTypes` | string |
| `ThreatNames` | string |
| `DetectionMethods` | string |
| `ConfidenceLevel` | string |
| `BulkComplaintLevel` | int |
| `EmailAction` | string |
| `EmailActionPolicy` | string |
| `EmailActionPolicyGuid` | string |
| `AuthenticationDetails` | string |
| `AttachmentCount` | int |
| `UrlCount` | int |
| `EmailLanguage` | string |
| `Connectors` | string |
| `OrgLevelAction` | string |
| `OrgLevelPolicy` | string |
| `UserLevelAction` | string |
| `UserLevelPolicy` | string |
| `ReportId` | string |
| `AdditionalFields` | string |
| `LatestDeliveryLocation` | string |
| `LatestDeliveryAction` | string |
| `OriginalThreatTypes` | string |
| `OriginalDetectionMethods` | string |
| `OriginalConfidenceLevel` | string |
| `DistributionList` | string |
| `ExchangeTransportRule` | string |
| `ForwardingInformation` | string |
| `Context` | string |
| `To` | string |
| `Cc` | string |
| `ThreatClassification` | string |
| `RecipientDomain` | string |
| `EmailSize` | long |
| `IsFirstContact` | int |

## EmailPostDeliveryEvents

Actions on email after delivery (ZAP, manual remediation).

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `NetworkMessageId` | string |
| `InternetMessageId` | string |
| `Action` | string |
| `ActionType` | string |
| `ActionTrigger` | string |
| `ApproverUpn` | string |
| `ActionResult` | string |
| `RecipientEmailAddress` | string |
| `DeliveryLocation` | string |
| `ThreatTypes` | string |
| `DetectionMethods` | string |
| `ReportId` | string |
| `SenderFromAddress` | string |
| `EmailDirection` | string |
| `SourceLocation` | string |

## EmailUrlInfo

URLs in emails.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `NetworkMessageId` | string |
| `Url` | string |
| `UrlDomain` | string |
| `UrlLocation` | string |
| `UrlChainId` | string |
| `UrlChainPosition` | int |
| `ReportId` | string |

## EntraIdSignInEvents

Entra ID interactive and non-interactive sign-ins (replaces AADSignInEventsBeta).

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `Application` | string |
| `ApplicationId` | string |
| `LogonType` | string |
| `EndpointCall` | string |
| `ErrorCode` | int |
| `CorrelationId` | string |
| `SessionId` | string |
| `AccountDisplayName` | string |
| `AccountObjectId` | string |
| `AccountUpn` | string |
| `IsExternalUser` | int |
| `IsGuestUser` | bool |
| `AlternateSignInName` | string |
| `LastPasswordChangeTimestamp` | datetime |
| `ResourceDisplayName` | string |
| `ResourceId` | string |
| `ResourceTenantId` | string |
| `DeviceName` | string |
| `OSPlatform` | string |
| `DeviceTrustType` | string |
| `IsManaged` | int |
| `IsCompliant` | int |
| `AuthenticationProcessingDetails` | string |
| `AuthenticationRequirement` | string |
| `TokenIssuerType` | string |
| `RiskLevelAggregated` | int |
| `RiskLevelDuringSignIn` | int |
| `RiskEventTypes` | string |
| `RiskState` | int |
| `UserAgent` | string |
| `ClientAppUsed` | string |
| `Browser` | string |
| `ConditionalAccessPolicies` | string |
| `ConditionalAccessStatus` | int |
| `IPAddress` | string |
| `Country` | string |
| `State` | string |
| `City` | string |
| `Latitude` | string |
| `Longitude` | string |
| `NetworkLocationDetails` | string |
| `RequestId` | string |
| `ReportId` | string |
| `EntraIdDeviceId` | string |
| `GatewayJA4` | string |
| `UniqueTokenId` | string |
| `IsSignInThroughGlobalSecureAccess` | bool |

## EntraIdSpnSignInEvents

Entra ID service principal and managed identity sign-ins.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `Application` | string |
| `ApplicationId` | string |
| `IsManagedIdentity` | bool |
| `ErrorCode` | int |
| `CorrelationId` | string |
| `ServicePrincipalName` | string |
| `ServicePrincipalId` | string |
| `ResourceDisplayName` | string |
| `ResourceId` | string |
| `ResourceTenantId` | string |
| `IPAddress` | string |
| `Country` | string |
| `State` | string |
| `City` | string |
| `Latitude` | string |
| `Longitude` | string |
| `RequestId` | string |
| `ReportId` | string |
| `GatewayJA4` | string |
| `IsConfidentialClient` | bool |
| `SessionId` | string |
| `UniqueTokenId` | string |
| `UserAgent` | string |

## IdentityInfo

Account information from Entra ID and Active Directory.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `ReportId` | string |
| `AccountObjectId` | string |
| `AccountUpn` | string |
| `OnPremSid` | string |
| `AccountDisplayName` | string |
| `AccountName` | string |
| `AccountDomain` | string |
| `Type` | string |
| `DistinguishedName` | string |
| `CloudSid` | string |
| `GivenName` | string |
| `Surname` | string |
| `Department` | string |
| `JobTitle` | string |
| `EmailAddress` | string |
| `SipProxyAddress` | string |
| `Address` | string |
| `City` | string |
| `Country` | string |
| `IsAccountEnabled` | bool |
| `Manager` | string |
| `Phone` | string |
| `CreatedDateTime` | datetime |
| `SourceProvider` | string |
| `ChangeSource` | string |
| `BlastRadius` | string |
| `CompanyName` | string |
| `DeletedDateTime` | datetime |
| `EmployeeId` | string |
| `OtherMailAddresses` | dynamic |
| `RiskLevel` | string |
| `RiskLevelDetails` | string |
| `State` | string |
| `Tags` | dynamic |
| `AssignedRoles` | dynamic |
| `CriticalityLevel` | int |
| `GroupMembership` | dynamic |
| `IdentityEnvironment` | string |
| `IdentityId` | string |
| `OnPremObjectId` | string |
| `PrivilegedEntraPimRoles` | dynamic |
| `RiskScore` | int |
| `RiskScoreUpdateTime` | datetime |
| `SourceProviders` | dynamic |
| `UserAccountControl` | string |

## IdentityLogonEvents

Authentication events from Active Directory (Defender for Identity) and online services.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `ActionType` | string |
| `Application` | string |
| `LogonType` | string |
| `Protocol` | string |
| `FailureReason` | string |
| `AccountName` | string |
| `AccountDomain` | string |
| `AccountUpn` | string |
| `AccountSid` | string |
| `AccountObjectId` | string |
| `AccountDisplayName` | string |
| `DeviceName` | string |
| `DeviceType` | string |
| `OSPlatform` | string |
| `IPAddress` | string |
| `Port` | int |
| `DestinationDeviceName` | string |
| `DestinationIPAddress` | string |
| `DestinationPort` | int |
| `TargetDeviceName` | string |
| `TargetAccountDisplayName` | string |
| `Location` | string |
| `ISP` | string |
| `ReportId` | string |
| `AdditionalFields` | dynamic |
| `LastSeenForUser` | dynamic |
| `UncommonForUser` | dynamic |

## UrlClickEvents

Safe Links clicks from email, Teams and Office apps.

| Column | Type |
|---|---|
| `Timestamp` | datetime |
| `Url` | string |
| `ActionType` | string |
| `AccountUpn` | string |
| `Workload` | string |
| `NetworkMessageId` | string |
| `ThreatTypes` | string |
| `DetectionMethods` | string |
| `IPAddress` | string |
| `IsClickedThrough` | bool |
| `UrlChain` | string |
| `ReportId` | string |
| `AppName` | string |
| `AppVersion` | string |
| `SourceId` | string |

# Windows event tables

Filled by `cindertrace collect windows` (see [COLLECT.md](COLLECT.md)), in the shape of the same table
in a Sentinel workspace. Import with `from cindertrace.schema.windows import WindowsEvent`.

## WindowsEvent

Windows event log records, one row per event, with the event's data in EventData.

| Column | Type | Meaning |
|---|---|---|
| `TimeGenerated` | datetime | When the event was created on the computer (UTC). |
| `Computer` | string | The computer that logged the event. |
| `Channel` | string | The channel the event was logged to, such as Security or System. |
| `Provider` | string | The provider that logged the event. |
| `EventID` | int | The provider's identifier for the event. |
| `Version` | int | The version of the event's definition. |
| `EventLevel` | int | The severity level: 1 critical, 2 error, 3 warning, 4 information, 5 verbose. |
| `EventLevelName` | string | The level as Windows names it. |
| `Task` | int | The task defined in the event. |
| `Opcode` | string | The opcode defined in the event. |
| `Keywords` | string | The keywords bitmask, as hexadecimal text. |
| `EventRecordId` | string | The record number the channel gave the event. |
| `Correlation` | string | The activity ID that groups related events, when the event has one. |
| `SystemProcessId` | int | The process that logged the event. |
| `SystemThreadId` | int | The thread that logged the event. |
| `SystemUserId` | string | The security ID of the account the event is about, when it has one. |
| `EventData` | dynamic | The event's data fields by name (EventData.TargetUserName), all as text. |
| `RawEventData` | string | The event's XML when it couldn't be read into EventData; empty otherwise. |
| `Type` | string | The table name, WindowsEvent. |

# Linux and macOS log tables

Filled by `cindertrace collect linux` and `cindertrace collect macos` (see [COLLECT.md](COLLECT.md)), in
the shape of the same table in a Sentinel workspace. Import with
`from cindertrace.schema.syslog import Syslog`. The running processes they collect go into
[DeviceProcessEvents](#deviceprocessevents).

## Syslog

Log entries from Linux and macOS computers, one row per entry.

| Column | Type | Meaning |
|---|---|---|
| `TimeGenerated` | datetime | When the entry was logged (UTC). |
| `Computer` | string | The computer the entry was collected from. |
| `EventTime` | datetime | When the program says it wrote the entry (UTC); the same as TimeGenerated when it doesn't say. |
| `Facility` | string | The syslog facility, such as auth, authpriv, daemon or kern. On macOS, the subsystem, such as com.apple.xpc.launchd. Empty for syslog text files. |
| `HostIP` | string | The address of the host that sent the entry; empty for local collection. |
| `HostName` | string | The host name the entry carries. |
| `ProcessID` | int | The process that logged the entry. |
| `ProcessName` | string | The program that logged the entry: its syslog identifier (such as sshd), else its command name. |
| `SeverityLevel` | string | emerg, alert, crit, err, warning, notice, info or debug. Empty for syslog text files. |
| `SourceSystem` | string | Linux or macOS. |
| `SyslogMessage` | string | The text of the entry. |
| `CollectorHostName` | string | The computer that collected the entry. |
| `Type` | string | The table name, Syslog. |

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/schema.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
