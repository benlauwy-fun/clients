import { lastValueFrom } from "rxjs";

import { UserVerificationDialogComponent } from "@bitwarden/auth/angular";
import { UserVerificationService } from "@bitwarden/common/auth/abstractions/user-verification/user-verification.service.abstraction";
import { VerificationType } from "@bitwarden/common/auth/enums/verification-type";
import { SecretVerificationRequest } from "@bitwarden/common/auth/models/request/secret-verification.request";
import {
  AccountRecoveryEnrollmentConsentRequest,
  ConfirmAccountRecoveryEnrollment,
} from "@bitwarden/common/auth/organization-invite";
import { VerificationWithSecret } from "@bitwarden/common/auth/types/verification";
import { DialogService } from "@bitwarden/components";
import { AccountRecoveryTrustComponent } from "@bitwarden/key-management-ui";

/**
 * Builds the invite-accept consent prompt: the user must trust the org key (name + fingerprint)
 * and verify their identity before their user key is encrypted to the org for account recovery.
 */
export function accountRecoveryEnrollmentConsentPrompt(
  dialogService: DialogService,
  userVerificationService: UserVerificationService,
): ConfirmAccountRecoveryEnrollment {
  return async (request: AccountRecoveryEnrollmentConsentRequest) => {
    const trustDialogRef = AccountRecoveryTrustComponent.open(dialogService, {
      name: request.organizationName,
      orgId: request.organizationId,
      publicKey: request.publicKey,
    });
    if ((await lastValueFrom(trustDialogRef.closed)) !== true) {
      return null;
    }

    let verificationRequest: SecretVerificationRequest | null = null;
    const result = await UserVerificationDialogComponent.open(dialogService, {
      title: "enrollAccountRecovery",
      calloutOptions: {
        text: "resetPasswordEnrollmentWarning",
        type: "warning",
      },
      verificationType: {
        type: "custom",
        verificationFn: async (secret: VerificationWithSecret) => {
          // Verifying an OTP consumes it, so leave OTPs to the server when it re-verifies.
          const verifyOnClient =
            !request.serverVerifiesSecret || secret.type === VerificationType.MasterPassword;
          if (verifyOnClient && !(await userVerificationService.verifyUser(secret))) {
            return false;
          }
          verificationRequest = await userVerificationService.buildRequest(secret);
          return true;
        },
      },
    });

    return result.userAction === "confirm" && result.verificationSuccess
      ? verificationRequest
      : null;
  };
}
