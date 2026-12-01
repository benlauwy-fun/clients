import { SecretVerificationRequest } from "../../models/request/secret-verification.request";

export type AccountRecoveryEnrollmentConsentRequest = {
  organizationId: string;
  organizationName: string;
  /** The organization public key the user key would be encrypted to. */
  publicKey: Uint8Array;
  /**
   * True when the accept request carries the returned secret and the server verifies it.
   * The prompt must then not consume single-use secrets (OTP) during client-side verification.
   */
  serverVerifiesSecret: boolean;
};

/**
 * Asks the user to trust the organization's public key (name + fingerprint) and to verify
 * their identity before the user key is encrypted to that key for account recovery.
 *
 * @returns the verification request on consent, or null if the user declined or cancelled.
 */
export type ConfirmAccountRecoveryEnrollment = (
  request: AccountRecoveryEnrollmentConsentRequest,
) => Promise<SecretVerificationRequest | null>;
