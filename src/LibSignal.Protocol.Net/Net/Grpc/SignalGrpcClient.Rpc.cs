// SPDX-License-Identifier: AGPL-3.0-only
// Port of the service definitions in rust/net/grpc/proto/KeyTransparencyService.proto and
// rust/net/grpc/proto/org/signal/chat/{account,attachments,backups,call_quality,calling,challenge,credentials,device,
// donations,keys,login_purchase,messages,one_time_donations,payments,product_configuration,profile,provisioning,
// remote_configuration,subscriptions}.proto (libsignal v0.110.0).

#nullable enable

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf.WellKnownTypes;
using AccountRpc = LibSignal.Net.Grpc.Account;
using AttachmentsRpc = LibSignal.Net.Grpc.Attachments;
using BackupsRpc = LibSignal.Net.Grpc.Backups;
using CallQualityRpc = LibSignal.Net.Grpc.CallQuality;
using CallingRpc = LibSignal.Net.Grpc.Calling;
using ChallengeRpc = LibSignal.Net.Grpc.Challenge;
using CredentialsRpc = LibSignal.Net.Grpc.Credentials;
using DeviceRpc = LibSignal.Net.Grpc.Device;
using DonationsRpc = LibSignal.Net.Grpc.Donations;
using KeyTransparencyServiceRpc = LibSignal.Net.Grpc.KeyTransparencyService;
using KeysRpc = LibSignal.Net.Grpc.Keys;
using MessagesRpc = LibSignal.Net.Grpc.Messages;
using PaymentsRpc = LibSignal.Net.Grpc.Payments;
using ProfileRpc = LibSignal.Net.Grpc.Profile;
using ProvisioningRpc = LibSignal.Net.Grpc.Provisioning;
using PurchaseRpc = LibSignal.Net.Grpc.Purchase;
using RemoteConfigurationRpc = LibSignal.Net.Grpc.RemoteConfiguration;

namespace LibSignal.Net;

public sealed partial class SignalGrpcClient
{
    /// <summary>Invokes KeyTransparencyQueryService.DistinguishedV2 with its protobuf request.</summary>
    public Task<KeyTransparencyServiceRpc.DistinguishedResponse> DistinguishedV2Async(KeyTransparencyServiceRpc.DistinguishedRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeyTransparencyServiceRpc.KeyTransparencyServiceReflection.Descriptor.Services[0].FindMethodByName("DistinguishedV2"),
            request, KeyTransparencyServiceRpc.DistinguishedResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes KeyTransparencyQueryService.SearchV2 with its protobuf request.</summary>
    public Task<KeyTransparencyServiceRpc.SearchResponseV2> SearchV2Async(KeyTransparencyServiceRpc.SearchRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeyTransparencyServiceRpc.KeyTransparencyServiceReflection.Descriptor.Services[0].FindMethodByName("SearchV2"),
            request, KeyTransparencyServiceRpc.SearchResponseV2.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes KeyTransparencyQueryService.MonitorV2 with its protobuf request.</summary>
    public Task<KeyTransparencyServiceRpc.MonitorResponseV2> MonitorV2Async(KeyTransparencyServiceRpc.MonitorRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeyTransparencyServiceRpc.KeyTransparencyServiceReflection.Descriptor.Services[0].FindMethodByName("MonitorV2"),
            request, KeyTransparencyServiceRpc.MonitorResponseV2.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.GetAccountIdentity with its protobuf request.</summary>
    public Task<AccountRpc.GetAccountIdentityResponse> GetAccountIdentityAsync(AccountRpc.GetAccountIdentityRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("GetAccountIdentity"),
            request, AccountRpc.GetAccountIdentityResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.GetEntitlements with its protobuf request.</summary>
    public Task<AccountRpc.GetEntitlementsResponse> GetEntitlementsAsync(AccountRpc.GetEntitlementsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("GetEntitlements"),
            request, AccountRpc.GetEntitlementsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.DeleteAccount with its protobuf request.</summary>
    public Task<AccountRpc.DeleteAccountResponse> DeleteAccountAsync(AccountRpc.DeleteAccountRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("DeleteAccount"),
            request, AccountRpc.DeleteAccountResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetRegistrationLock with its protobuf request.</summary>
    public Task<AccountRpc.SetRegistrationLockResponse> SetRegistrationLockAsync(AccountRpc.SetRegistrationLockRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetRegistrationLock"),
            request, AccountRpc.SetRegistrationLockResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ClearRegistrationLock with its protobuf request.</summary>
    public Task<AccountRpc.ClearRegistrationLockResponse> ClearRegistrationLockAsync(AccountRpc.ClearRegistrationLockRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ClearRegistrationLock"),
            request, AccountRpc.ClearRegistrationLockResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ReserveUsernameHash with its protobuf request.</summary>
    public Task<AccountRpc.ReserveUsernameHashResponse> ReserveUsernameHashAsync(AccountRpc.ReserveUsernameHashRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ReserveUsernameHash"),
            request, AccountRpc.ReserveUsernameHashResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ConfirmUsernameHash with its protobuf request.</summary>
    public Task<AccountRpc.ConfirmUsernameHashResponse> ConfirmUsernameHashAsync(AccountRpc.ConfirmUsernameHashRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ConfirmUsernameHash"),
            request, AccountRpc.ConfirmUsernameHashResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.DeleteUsernameHash with its protobuf request.</summary>
    public Task<AccountRpc.DeleteUsernameHashResponse> DeleteUsernameHashAsync(AccountRpc.DeleteUsernameHashRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("DeleteUsernameHash"),
            request, AccountRpc.DeleteUsernameHashResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetUsernameLink with its protobuf request.</summary>
    public Task<AccountRpc.SetUsernameLinkResponse> SetUsernameLinkAsync(AccountRpc.SetUsernameLinkRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetUsernameLink"),
            request, AccountRpc.SetUsernameLinkResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.DeleteUsernameLink with its protobuf request.</summary>
    public Task<AccountRpc.DeleteUsernameLinkResponse> DeleteUsernameLinkAsync(AccountRpc.DeleteUsernameLinkRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("DeleteUsernameLink"),
            request, AccountRpc.DeleteUsernameLinkResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ConfigureUnidentifiedAccess with its protobuf request.</summary>
    public Task<AccountRpc.ConfigureUnidentifiedAccessResponse> ConfigureUnidentifiedAccessAsync(AccountRpc.ConfigureUnidentifiedAccessRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ConfigureUnidentifiedAccess"),
            request, AccountRpc.ConfigureUnidentifiedAccessResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetDiscoverableByPhoneNumber with its protobuf request.</summary>
    public Task<AccountRpc.SetDiscoverableByPhoneNumberResponse> SetDiscoverableByPhoneNumberAsync(AccountRpc.SetDiscoverableByPhoneNumberRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetDiscoverableByPhoneNumber"),
            request, AccountRpc.SetDiscoverableByPhoneNumberResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetRegistrationRecoveryPassword with its protobuf request.</summary>
    public Task<AccountRpc.SetRegistrationRecoveryPasswordResponse> SetRegistrationRecoveryPasswordAsync(AccountRpc.SetRegistrationRecoveryPasswordRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetRegistrationRecoveryPassword"),
            request, AccountRpc.SetRegistrationRecoveryPasswordResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetZkCredentialKey with its protobuf request.</summary>
    public Task<AccountRpc.SetZkCredentialKeyResponse> SetZkCredentialKeyAsync(AccountRpc.SetZkCredentialKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetZkCredentialKey"),
            request, AccountRpc.SetZkCredentialKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ChangeNumber with its protobuf request.</summary>
    public Task<AccountRpc.ChangeNumberResponse> ChangeNumberAsync(AccountRpc.ChangeNumberRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ChangeNumber"),
            request, AccountRpc.ChangeNumberResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.GetAccountDataReport with its protobuf request.</summary>
    public Task<AccountRpc.GetAccountDataReportResponse> GetAccountDataReportAsync(AccountRpc.GetAccountDataReportRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("GetAccountDataReport"),
            request, AccountRpc.GetAccountDataReportResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.GetCapabilities with its protobuf request.</summary>
    public Task<AccountRpc.GetCapabilitiesResponse> GetAccountCapabilitiesAsync(AccountRpc.GetCapabilitiesRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("GetCapabilities"),
            request, AccountRpc.GetCapabilitiesResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.GenerateTotpKey with its protobuf request.</summary>
    public Task<AccountRpc.GenerateTotpKeyResponse> GenerateTotpKeyAsync(AccountRpc.GenerateTotpKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("GenerateTotpKey"),
            request, AccountRpc.GenerateTotpKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ConfirmTotpKey with its protobuf request.</summary>
    public Task<AccountRpc.ConfirmTotpKeyResponse> ConfirmTotpKeyAsync(AccountRpc.ConfirmTotpKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ConfirmTotpKey"),
            request, AccountRpc.ConfirmTotpKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.StartWebAuthnRegistration with its protobuf request.</summary>
    public Task<AccountRpc.StartWebAuthnRegistrationResponse> StartWebAuthnRegistrationAsync(AccountRpc.StartWebAuthnRegistrationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("StartWebAuthnRegistration"),
            request, AccountRpc.StartWebAuthnRegistrationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.FinishWebAuthnRegistration with its protobuf request.</summary>
    public Task<AccountRpc.FinishWebAuthnRegistrationResponse> FinishWebAuthnRegistrationAsync(AccountRpc.FinishWebAuthnRegistrationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("FinishWebAuthnRegistration"),
            request, AccountRpc.FinishWebAuthnRegistrationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.ListMfaKeys with its protobuf request.</summary>
    public Task<AccountRpc.ListMfaKeysResponse> ListMfaKeysAsync(AccountRpc.ListMfaKeysRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("ListMfaKeys"),
            request, AccountRpc.ListMfaKeysResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.SetMfaKeyMetadata with its protobuf request.</summary>
    public Task<AccountRpc.SetMfaKeyMetadataResponse> SetMfaKeyMetadataAsync(AccountRpc.SetMfaKeyMetadataRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("SetMfaKeyMetadata"),
            request, AccountRpc.SetMfaKeyMetadataResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.RemoveMfaKey with its protobuf request.</summary>
    public Task<AccountRpc.RemoveMfaKeyResponse> RemoveMfaKeyAsync(AccountRpc.RemoveMfaKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("RemoveMfaKey"),
            request, AccountRpc.RemoveMfaKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.StartMfaVerification with its protobuf request.</summary>
    public Task<AccountRpc.StartMfaVerificationResponse> StartMfaVerificationAsync(AccountRpc.StartMfaVerificationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("StartMfaVerification"),
            request, AccountRpc.StartMfaVerificationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Accounts.FinishMfaVerification with its protobuf request.</summary>
    public Task<AccountRpc.FinishMfaVerificationResponse> FinishMfaVerificationAsync(AccountRpc.FinishMfaVerificationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[0].FindMethodByName("FinishMfaVerification"),
            request, AccountRpc.FinishMfaVerificationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes AccountsAnonymous.CheckAccountExistence with its protobuf request.</summary>
    public Task<AccountRpc.CheckAccountExistenceResponse> CheckAccountExistenceAsync(AccountRpc.CheckAccountExistenceRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[1].FindMethodByName("CheckAccountExistence"),
            request, AccountRpc.CheckAccountExistenceResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes AccountsAnonymous.LookupUsernameHash with its protobuf request.</summary>
    public Task<AccountRpc.LookupUsernameHashResponse> LookupUsernameHashAsync(AccountRpc.LookupUsernameHashRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[1].FindMethodByName("LookupUsernameHash"),
            request, AccountRpc.LookupUsernameHashResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes AccountsAnonymous.LookupUsernameLink with its protobuf request.</summary>
    public Task<AccountRpc.LookupUsernameLinkResponse> LookupUsernameLinkAsync(AccountRpc.LookupUsernameLinkRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[1].FindMethodByName("LookupUsernameLink"),
            request, AccountRpc.LookupUsernameLinkResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes AccountsAnonymous.GetCapabilities with its protobuf request.</summary>
    public Task<AccountRpc.GetCapabilitiesAnonymousResponse> GetAnonymousAccountCapabilitiesAsync(AccountRpc.GetCapabilitiesAnonymousRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AccountRpc.AccountReflection.Descriptor.Services[1].FindMethodByName("GetCapabilities"),
            request, AccountRpc.GetCapabilitiesAnonymousResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Attachments.GetUploadForm with its protobuf request.</summary>
    public Task<AttachmentsRpc.GetUploadFormResponse> GetAttachmentUploadFormAsync(AttachmentsRpc.GetUploadFormRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AttachmentsRpc.AttachmentsReflection.Descriptor.Services[0].FindMethodByName("GetUploadForm"),
            request, AttachmentsRpc.GetUploadFormResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Attachments.GetStickerUploadForm with its protobuf request.</summary>
    public Task<AttachmentsRpc.GetStickerUploadFormResponse> GetStickerUploadFormAsync(AttachmentsRpc.GetStickerUploadFormRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(AttachmentsRpc.AttachmentsReflection.Descriptor.Services[0].FindMethodByName("GetStickerUploadForm"),
            request, AttachmentsRpc.GetStickerUploadFormResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Backups.SetBackupId with its protobuf request.</summary>
    public Task<BackupsRpc.SetBackupIdResponse> SetBackupIdAsync(BackupsRpc.SetBackupIdRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[0].FindMethodByName("SetBackupId"),
            request, BackupsRpc.SetBackupIdResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Backups.RedeemReceipt with its protobuf request.</summary>
    public Task<BackupsRpc.RedeemReceiptResponse> RedeemBackupReceiptAsync(BackupsRpc.RedeemReceiptRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[0].FindMethodByName("RedeemReceipt"),
            request, BackupsRpc.RedeemReceiptResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Backups.GetBackupAuthCredentials with its protobuf request.</summary>
    public Task<BackupsRpc.GetBackupAuthCredentialsResponse> GetBackupAuthCredentialsAsync(BackupsRpc.GetBackupAuthCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[0].FindMethodByName("GetBackupAuthCredentials"),
            request, BackupsRpc.GetBackupAuthCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Backups.GetBackupIdLimits with its protobuf request.</summary>
    public Task<BackupsRpc.GetBackupIdLimitsResponse> GetBackupIdLimitsAsync(Empty request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[0].FindMethodByName("GetBackupIdLimits"),
            request, BackupsRpc.GetBackupIdLimitsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.GetCdnCredentials with its protobuf request.</summary>
    public Task<BackupsRpc.GetCdnCredentialsResponse> GetCdnCredentialsAsync(BackupsRpc.GetCdnCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("GetCdnCredentials"),
            request, BackupsRpc.GetCdnCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.GetSvrBCredentials with its protobuf request.</summary>
    public Task<BackupsRpc.GetSvrBCredentialsResponse> GetSvrBCredentialsAsync(BackupsRpc.GetSvrBCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("GetSvrBCredentials"),
            request, BackupsRpc.GetSvrBCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.GetMessageBackupInfo with its protobuf request.</summary>
    public Task<BackupsRpc.GetMessageBackupInfoResponse> GetMessageBackupInfoAsync(BackupsRpc.GetBackupInfoRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("GetMessageBackupInfo"),
            request, BackupsRpc.GetMessageBackupInfoResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.GetMediaBackupInfo with its protobuf request.</summary>
    public Task<BackupsRpc.GetMediaBackupInfoResponse> GetMediaBackupInfoAsync(BackupsRpc.GetBackupInfoRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("GetMediaBackupInfo"),
            request, BackupsRpc.GetMediaBackupInfoResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.SetPublicKey with its protobuf request.</summary>
    public Task<BackupsRpc.SetPublicKeyResponse> SetPublicKeyAsync(BackupsRpc.SetPublicKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("SetPublicKey"),
            request, BackupsRpc.SetPublicKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.Refresh with its protobuf request.</summary>
    public Task<BackupsRpc.RefreshResponse> RefreshAsync(BackupsRpc.RefreshRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("Refresh"),
            request, BackupsRpc.RefreshResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.GetUploadForm with its protobuf request.</summary>
    public Task<BackupsRpc.GetUploadFormResponse> GetBackupUploadFormAsync(BackupsRpc.GetUploadFormRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("GetUploadForm"),
            request, BackupsRpc.GetUploadFormResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.CopyMedia with its protobuf request.</summary>
    public IAsyncEnumerable<BackupsRpc.CopyMediaResponse> CopyMediaAsync(BackupsRpc.CopyMediaRequest request,
        CancellationToken cancellationToken = default) =>
        CallServerStreamingAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("CopyMedia"),
            request, BackupsRpc.CopyMediaResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.ListMedia with its protobuf request.</summary>
    public Task<BackupsRpc.ListMediaResponse> ListMediaAsync(BackupsRpc.ListMediaRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("ListMedia"),
            request, BackupsRpc.ListMediaResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.DeleteMedia with its protobuf request.</summary>
    public IAsyncEnumerable<BackupsRpc.DeleteMediaResponse> DeleteMediaAsync(BackupsRpc.DeleteMediaRequest request,
        CancellationToken cancellationToken = default) =>
        CallServerStreamingAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("DeleteMedia"),
            request, BackupsRpc.DeleteMediaResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes BackupsAnonymous.DeleteAll with its protobuf request.</summary>
    public Task<BackupsRpc.DeleteAllResponse> DeleteAllAsync(BackupsRpc.DeleteAllRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(BackupsRpc.BackupsReflection.Descriptor.Services[1].FindMethodByName("DeleteAll"),
            request, BackupsRpc.DeleteAllResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes CallQuality.SubmitCallQualitySurvey with its protobuf request.</summary>
    public Task<CallQualityRpc.SubmitCallQualitySurveyResponse> SubmitCallQualitySurveyAsync(CallQualityRpc.SubmitCallQualitySurveyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CallQualityRpc.CallQualityReflection.Descriptor.Services[0].FindMethodByName("SubmitCallQualitySurvey"),
            request, CallQualityRpc.SubmitCallQualitySurveyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Calling.GetCallingRelays with its protobuf request.</summary>
    public Task<CallingRpc.GetCallingRelaysResponse> GetCallingRelaysAsync(CallingRpc.GetCallingRelaysRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CallingRpc.CallingReflection.Descriptor.Services[0].FindMethodByName("GetCallingRelays"),
            request, CallingRpc.GetCallingRelaysResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Challenge.AnswerChallenge with its protobuf request.</summary>
    public Task<ChallengeRpc.AnswerChallengeResponse> AnswerChallengeAsync(ChallengeRpc.AnswerChallengeRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ChallengeRpc.ChallengeReflection.Descriptor.Services[0].FindMethodByName("AnswerChallenge"),
            request, ChallengeRpc.AnswerChallengeResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Challenge.RequestPushChallenge with its protobuf request.</summary>
    public Task<ChallengeRpc.RequestPushChallengeResponse> RequestPushChallengeAsync(ChallengeRpc.RequestPushChallengeRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ChallengeRpc.ChallengeReflection.Descriptor.Services[0].FindMethodByName("RequestPushChallenge"),
            request, ChallengeRpc.RequestPushChallengeResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Credentials.GetExternalServiceCredentials with its protobuf request.</summary>
    public Task<CredentialsRpc.GetExternalServiceCredentialsResponse> GetExternalServiceCredentialsAsync(CredentialsRpc.GetExternalServiceCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CredentialsRpc.CredentialsReflection.Descriptor.Services[0].FindMethodByName("GetExternalServiceCredentials"),
            request, CredentialsRpc.GetExternalServiceCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Credentials.GetDeliveryCertificate with its protobuf request.</summary>
    public Task<CredentialsRpc.GetDeliveryCertificateResponse> GetDeliveryCertificateAsync(CredentialsRpc.GetDeliveryCertificateRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CredentialsRpc.CredentialsReflection.Descriptor.Services[0].FindMethodByName("GetDeliveryCertificate"),
            request, CredentialsRpc.GetDeliveryCertificateResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Credentials.GetGroupCredentials with its protobuf request.</summary>
    public Task<CredentialsRpc.GetGroupCredentialsResponse> GetGroupCredentialsAsync(CredentialsRpc.GetGroupCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CredentialsRpc.CredentialsReflection.Descriptor.Services[0].FindMethodByName("GetGroupCredentials"),
            request, CredentialsRpc.GetGroupCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Credentials.GetCreateCallLinkCredential with its protobuf request.</summary>
    public Task<CredentialsRpc.GetCreateCallLinkCredentialResponse> GetCreateCallLinkCredentialAsync(CredentialsRpc.GetCreateCallLinkCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CredentialsRpc.CredentialsReflection.Descriptor.Services[0].FindMethodByName("GetCreateCallLinkCredential"),
            request, CredentialsRpc.GetCreateCallLinkCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes CredentialsAnonymous.CheckSvrCredentials with its protobuf request.</summary>
    public Task<CredentialsRpc.CheckSvrCredentialsResponse> CheckSvrCredentialsAsync(CredentialsRpc.CheckSvrCredentialsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(CredentialsRpc.CredentialsReflection.Descriptor.Services[1].FindMethodByName("CheckSvrCredentials"),
            request, CredentialsRpc.CheckSvrCredentialsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.GetDevices with its protobuf request.</summary>
    public Task<DeviceRpc.GetDevicesResponse> GetDevicesAsync(DeviceRpc.GetDevicesRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("GetDevices"),
            request, DeviceRpc.GetDevicesResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.RemoveDevice with its protobuf request.</summary>
    public Task<DeviceRpc.RemoveDeviceResponse> RemoveDeviceAsync(DeviceRpc.RemoveDeviceRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("RemoveDevice"),
            request, DeviceRpc.RemoveDeviceResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.SetDeviceName with its protobuf request.</summary>
    public Task<DeviceRpc.SetDeviceNameResponse> SetDeviceNameAsync(DeviceRpc.SetDeviceNameRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("SetDeviceName"),
            request, DeviceRpc.SetDeviceNameResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.SetPushToken with its protobuf request.</summary>
    public Task<DeviceRpc.SetPushTokenResponse> SetPushTokenAsync(DeviceRpc.SetPushTokenRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("SetPushToken"),
            request, DeviceRpc.SetPushTokenResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.ClearPushToken with its protobuf request.</summary>
    public Task<DeviceRpc.ClearPushTokenResponse> ClearPushTokenAsync(DeviceRpc.ClearPushTokenRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("ClearPushToken"),
            request, DeviceRpc.ClearPushTokenResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.SetCapabilities with its protobuf request.</summary>
    public Task<DeviceRpc.SetCapabilitiesResponse> SetCapabilitiesAsync(DeviceRpc.SetCapabilitiesRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("SetCapabilities"),
            request, DeviceRpc.SetCapabilitiesResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Devices.ChangeDevicePassword with its protobuf request.</summary>
    public Task<DeviceRpc.ChangeDevicePasswordResponse> ChangeDevicePasswordAsync(DeviceRpc.ChangeDevicePasswordRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DeviceRpc.DeviceReflection.Descriptor.Services[0].FindMethodByName("ChangeDevicePassword"),
            request, DeviceRpc.ChangeDevicePasswordResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Donations.RedeemReceipt with its protobuf request.</summary>
    public Task<DonationsRpc.RedeemReceiptResponse> RedeemDonationReceiptAsync(DonationsRpc.RedeemReceiptRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DonationsRpc.DonationsReflection.Descriptor.Services[0].FindMethodByName("RedeemReceipt"),
            request, DonationsRpc.RedeemReceiptResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Donations.CreateDonationPermits with its protobuf request.</summary>
    public Task<DonationsRpc.CreateDonationPermitsResponse> CreateDonationPermitsAsync(DonationsRpc.CreateDonationPermitsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(DonationsRpc.DonationsReflection.Descriptor.Services[0].FindMethodByName("CreateDonationPermits"),
            request, DonationsRpc.CreateDonationPermitsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.GetPreKeyCount with its protobuf request.</summary>
    public Task<KeysRpc.GetPreKeyCountResponse> GetPreKeyCountAsync(KeysRpc.GetPreKeyCountRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("GetPreKeyCount"),
            request, KeysRpc.GetPreKeyCountResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.GetPreKeys with its protobuf request.</summary>
    public Task<KeysRpc.GetPreKeysResponse> GetPreKeysAsync(KeysRpc.GetPreKeysRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("GetPreKeys"),
            request, KeysRpc.GetPreKeysResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.SetOneTimeEcPreKeys with its protobuf request.</summary>
    public Task<KeysRpc.SetPreKeyResponse> SetOneTimeEcPreKeysAsync(KeysRpc.SetOneTimeEcPreKeysRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("SetOneTimeEcPreKeys"),
            request, KeysRpc.SetPreKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.SetOneTimeKemSignedPreKeys with its protobuf request.</summary>
    public Task<KeysRpc.SetPreKeyResponse> SetOneTimeKemSignedPreKeysAsync(KeysRpc.SetOneTimeKemSignedPreKeysRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("SetOneTimeKemSignedPreKeys"),
            request, KeysRpc.SetPreKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.SetEcSignedPreKey with its protobuf request.</summary>
    public Task<KeysRpc.SetPreKeyResponse> SetEcSignedPreKeyAsync(KeysRpc.SetEcSignedPreKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("SetEcSignedPreKey"),
            request, KeysRpc.SetPreKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Keys.SetKemLastResortPreKey with its protobuf request.</summary>
    public Task<KeysRpc.SetPreKeyResponse> SetKemLastResortPreKeyAsync(KeysRpc.SetKemLastResortPreKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[0].FindMethodByName("SetKemLastResortPreKey"),
            request, KeysRpc.SetPreKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes KeysAnonymous.GetPreKeys with its protobuf request.</summary>
    public Task<KeysRpc.GetPreKeysAnonymousResponse> GetAnonymousPreKeysAsync(KeysRpc.GetPreKeysAnonymousRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(KeysRpc.KeysReflection.Descriptor.Services[1].FindMethodByName("GetPreKeys"),
            request, KeysRpc.GetPreKeysAnonymousResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes LoginPurchase.CreateLoginReceiptCredential with its protobuf request.</summary>
    public Task<PurchaseRpc.CreateLoginReceiptCredentialResponse> CreateLoginReceiptCredentialAsync(PurchaseRpc.CreateLoginReceiptCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.LoginPurchaseReflection.Descriptor.Services[0].FindMethodByName("CreateLoginReceiptCredential"),
            request, PurchaseRpc.CreateLoginReceiptCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Messages.SendMessage with its protobuf request.</summary>
    public Task<MessagesRpc.SendMessageAuthenticatedSenderResponse> SendMessageAsync(MessagesRpc.SendAuthenticatedSenderMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[0].FindMethodByName("SendMessage"),
            request, MessagesRpc.SendMessageAuthenticatedSenderResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Messages.SendSyncMessage with its protobuf request.</summary>
    public Task<MessagesRpc.SendMessageAuthenticatedSenderResponse> SendSyncMessageAsync(MessagesRpc.SendSyncMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[0].FindMethodByName("SendSyncMessage"),
            request, MessagesRpc.SendMessageAuthenticatedSenderResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Messages.ReportMessage with its protobuf request.</summary>
    public Task<MessagesRpc.ReportMessageResponse> ReportMessageAsync(MessagesRpc.ReportMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[0].FindMethodByName("ReportMessage"),
            request, MessagesRpc.ReportMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes MessagesAnonymous.SendSingleRecipientMessage with its protobuf request.</summary>
    public Task<MessagesRpc.SendMessageResponse> SendSingleRecipientMessageAsync(MessagesRpc.SendSealedSenderMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[1].FindMethodByName("SendSingleRecipientMessage"),
            request, MessagesRpc.SendMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes MessagesAnonymous.SendMultiRecipientMessage with its protobuf request.</summary>
    public Task<MessagesRpc.SendMultiRecipientMessageResponse> SendMultiRecipientMessageAsync(MessagesRpc.SendMultiRecipientMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[1].FindMethodByName("SendMultiRecipientMessage"),
            request, MessagesRpc.SendMultiRecipientMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes MessagesAnonymous.SendStory with its protobuf request.</summary>
    public Task<MessagesRpc.SendMessageResponse> SendStoryAsync(MessagesRpc.SendStoryMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[1].FindMethodByName("SendStory"),
            request, MessagesRpc.SendMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes MessagesAnonymous.SendMultiRecipientStory with its protobuf request.</summary>
    public Task<MessagesRpc.SendMultiRecipientMessageResponse> SendMultiRecipientStoryAsync(MessagesRpc.SendMultiRecipientStoryRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(MessagesRpc.MessagesReflection.Descriptor.Services[1].FindMethodByName("SendMultiRecipientStory"),
            request, MessagesRpc.SendMultiRecipientMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes OneTimeDonations.CreateStripeBoost with its protobuf request.</summary>
    public Task<PurchaseRpc.CreateStripeBoostResponse> CreateStripeBoostAsync(PurchaseRpc.CreateStripeBoostRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.OneTimeDonationsReflection.Descriptor.Services[0].FindMethodByName("CreateStripeBoost"),
            request, PurchaseRpc.CreateStripeBoostResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes OneTimeDonations.CreatePayPalBoost with its protobuf request.</summary>
    public Task<PurchaseRpc.CreatePayPalBoostResponse> CreatePayPalBoostAsync(PurchaseRpc.CreatePayPalBoostRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.OneTimeDonationsReflection.Descriptor.Services[0].FindMethodByName("CreatePayPalBoost"),
            request, PurchaseRpc.CreatePayPalBoostResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes OneTimeDonations.ConfirmPayPalBoost with its protobuf request.</summary>
    public Task<PurchaseRpc.ConfirmPayPalBoostResponse> ConfirmPayPalBoostAsync(PurchaseRpc.ConfirmPayPalBoostRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.OneTimeDonationsReflection.Descriptor.Services[0].FindMethodByName("ConfirmPayPalBoost"),
            request, PurchaseRpc.ConfirmPayPalBoostResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes OneTimeDonations.CreateBoostReceiptCredential with its protobuf request.</summary>
    public Task<PurchaseRpc.CreateBoostReceiptCredentialResponse> CreateBoostReceiptCredentialAsync(PurchaseRpc.CreateBoostReceiptCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.OneTimeDonationsReflection.Descriptor.Services[0].FindMethodByName("CreateBoostReceiptCredential"),
            request, PurchaseRpc.CreateBoostReceiptCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Payments.GetCurrencyConversions with its protobuf request.</summary>
    public Task<PaymentsRpc.GetCurrencyConversionsResponse> GetCurrencyConversionsAsync(PaymentsRpc.GetCurrencyConversionsRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PaymentsRpc.PaymentsReflection.Descriptor.Services[0].FindMethodByName("GetCurrencyConversions"),
            request, PaymentsRpc.GetCurrencyConversionsResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProductConfiguration.GetConfiguration with its protobuf request.</summary>
    public Task<PurchaseRpc.GetConfigurationResponse> GetPurchaseProductConfigurationAsync(PurchaseRpc.GetConfigurationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.ProductConfigurationReflection.Descriptor.Services[0].FindMethodByName("GetConfiguration"),
            request, PurchaseRpc.GetConfigurationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Profile.SetProfile with its protobuf request.</summary>
    public Task<ProfileRpc.SetProfileResponse> SetProfileAsync(ProfileRpc.SetProfileRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[0].FindMethodByName("SetProfile"),
            request, ProfileRpc.SetProfileResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Profile.GetProfile with its protobuf request.</summary>
    public Task<ProfileRpc.GetProfileResponse> GetProfileAsync(ProfileRpc.GetProfileRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[0].FindMethodByName("GetProfile"),
            request, ProfileRpc.GetProfileResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Profile.GetAvatarCredential with its protobuf request.</summary>
    public Task<ProfileRpc.GetAvatarCredentialResponse> GetAvatarCredentialAsync(ProfileRpc.GetAvatarCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[0].FindMethodByName("GetAvatarCredential"),
            request, ProfileRpc.GetAvatarCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Profile.SetV1Avatar with its protobuf request.</summary>
    public Task<ProfileRpc.SetV1AvatarResponse> SetV1AvatarAsync(ProfileRpc.SetV1AvatarRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[0].FindMethodByName("SetV1Avatar"),
            request, ProfileRpc.SetV1AvatarResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProfileAnonymous.GetProfile with its protobuf request.</summary>
    public Task<ProfileRpc.GetProfileAnonymousResponse> GetAnonymousProfileAsync(ProfileRpc.GetProfileAnonymousRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[1].FindMethodByName("GetProfile"),
            request, ProfileRpc.GetProfileAnonymousResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProfileAnonymous.GetProfileKeyCredential with its protobuf request.</summary>
    public Task<ProfileRpc.GetProfileKeyCredentialResponse> GetProfileKeyCredentialAsync(ProfileRpc.GetProfileKeyCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[1].FindMethodByName("GetProfileKeyCredential"),
            request, ProfileRpc.GetProfileKeyCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProfileAnonymous.GetAvatarUploadForm with its protobuf request.</summary>
    public Task<ProfileRpc.GetAvatarUploadFormResponse> GetAvatarUploadFormAsync(ProfileRpc.GetAvatarUploadFormRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[1].FindMethodByName("GetAvatarUploadForm"),
            request, ProfileRpc.GetAvatarUploadFormResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProfileAnonymous.ExtendAvatarTTL with its protobuf request.</summary>
    public Task<ProfileRpc.ExtendAvatarTTLResponse> ExtendAvatarTTLAsync(ProfileRpc.ExtendAvatarTTLRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[1].FindMethodByName("ExtendAvatarTTL"),
            request, ProfileRpc.ExtendAvatarTTLResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProfileAnonymous.DeleteAvatar with its protobuf request.</summary>
    public Task<ProfileRpc.DeleteAvatarResponse> DeleteAvatarAsync(ProfileRpc.DeleteAvatarRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProfileRpc.ProfileReflection.Descriptor.Services[1].FindMethodByName("DeleteAvatar"),
            request, ProfileRpc.DeleteAvatarResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes ProvisioningAnonymous.OpenProvisioningSession with its protobuf request.</summary>
    public IAsyncEnumerable<ProvisioningRpc.ProvisioningSessionEvent> OpenProvisioningSessionAsync(ProvisioningRpc.OpenProvisioningSessionRequest request,
        CancellationToken cancellationToken = default) =>
        CallServerStreamingAsync(ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession"),
            request, ProvisioningRpc.ProvisioningSessionEvent.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Provisioning.GetProvisioningPublicKey with its protobuf request.</summary>
    public Task<ProvisioningRpc.GetProvisioningPublicKeyResponse> GetProvisioningPublicKeyAsync(ProvisioningRpc.GetProvisioningPublicKeyRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProvisioningRpc.ProvisioningReflection.Descriptor.Services[1].FindMethodByName("GetProvisioningPublicKey"),
            request, ProvisioningRpc.GetProvisioningPublicKeyResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Provisioning.SendProvisioningMessage with its protobuf request.</summary>
    public Task<ProvisioningRpc.SendProvisioningMessageResponse> SendProvisioningMessageAsync(ProvisioningRpc.SendProvisioningMessageRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(ProvisioningRpc.ProvisioningReflection.Descriptor.Services[1].FindMethodByName("SendProvisioningMessage"),
            request, ProvisioningRpc.SendProvisioningMessageResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes RemoteConfiguration.GetConfiguration with its protobuf request.</summary>
    public Task<RemoteConfigurationRpc.GetConfigurationResponse> GetRemoteConfigurationAsync(RemoteConfigurationRpc.GetConfigurationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(RemoteConfigurationRpc.RemoteConfigurationReflection.Descriptor.Services[0].FindMethodByName("GetConfiguration"),
            request, RemoteConfigurationRpc.GetConfigurationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes RemoteConfiguration.GetBadges with its protobuf request.</summary>
    public Task<RemoteConfigurationRpc.GetBadgesResponse> GetBadgesAsync(RemoteConfigurationRpc.GetBadgesRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(RemoteConfigurationRpc.RemoteConfigurationReflection.Descriptor.Services[0].FindMethodByName("GetBadges"),
            request, RemoteConfigurationRpc.GetBadgesResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.UpdateSubscriber with its protobuf request.</summary>
    public Task<PurchaseRpc.UpdateSubscriberResponse> UpdateSubscriberAsync(PurchaseRpc.UpdateSubscriberRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("UpdateSubscriber"),
            request, PurchaseRpc.UpdateSubscriberResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.DeleteSubscriber with its protobuf request.</summary>
    public Task<PurchaseRpc.DeleteSubscriberResponse> DeleteSubscriberAsync(PurchaseRpc.DeleteSubscriberRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("DeleteSubscriber"),
            request, PurchaseRpc.DeleteSubscriberResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.CreateStripePaymentMethod with its protobuf request.</summary>
    public Task<PurchaseRpc.CreateStripePaymentMethodResponse> CreateStripePaymentMethodAsync(PurchaseRpc.CreateStripePaymentMethodRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("CreateStripePaymentMethod"),
            request, PurchaseRpc.CreateStripePaymentMethodResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.CreatePayPalPaymentMethod with its protobuf request.</summary>
    public Task<PurchaseRpc.CreatePayPalPaymentMethodResponse> CreatePayPalPaymentMethodAsync(PurchaseRpc.CreatePayPalPaymentMethodRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("CreatePayPalPaymentMethod"),
            request, PurchaseRpc.CreatePayPalPaymentMethodResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.SetDefaultPaymentMethod with its protobuf request.</summary>
    public Task<PurchaseRpc.SetDefaultPaymentMethodResponse> SetDefaultPaymentMethodAsync(PurchaseRpc.SetDefaultPaymentMethodRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("SetDefaultPaymentMethod"),
            request, PurchaseRpc.SetDefaultPaymentMethodResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.SetSubscriptionLevel with its protobuf request.</summary>
    public Task<PurchaseRpc.SetSubscriptionLevelResponse> SetSubscriptionLevelAsync(PurchaseRpc.SetSubscriptionLevelRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("SetSubscriptionLevel"),
            request, PurchaseRpc.SetSubscriptionLevelResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.GetSubscriptionInformation with its protobuf request.</summary>
    public Task<PurchaseRpc.GetSubscriptionInformationResponse> GetSubscriptionInformationAsync(PurchaseRpc.GetSubscriptionInformationRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("GetSubscriptionInformation"),
            request, PurchaseRpc.GetSubscriptionInformationResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.GetReceiptCredential with its protobuf request.</summary>
    public Task<PurchaseRpc.GetReceiptCredentialResponse> GetReceiptCredentialAsync(PurchaseRpc.GetReceiptCredentialRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("GetReceiptCredential"),
            request, PurchaseRpc.GetReceiptCredentialResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.SetIapSubscription with its protobuf request.</summary>
    public Task<PurchaseRpc.SetIapSubscriptionResponse> SetIapSubscriptionAsync(PurchaseRpc.SetIapSubscriptionRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("SetIapSubscription"),
            request, PurchaseRpc.SetIapSubscriptionResponse.Parser, cancellationToken: cancellationToken);

    /// <summary>Invokes Subscriptions.GetBankMandate with its protobuf request.</summary>
    public Task<PurchaseRpc.GetBankMandateResponse> GetBankMandateAsync(PurchaseRpc.GetBankMandateRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync(PurchaseRpc.SubscriptionsReflection.Descriptor.Services[0].FindMethodByName("GetBankMandate"),
            request, PurchaseRpc.GetBankMandateResponse.Parser, cancellationToken: cancellationToken);
}
