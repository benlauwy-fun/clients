export class OrganizationUserAcceptRequest {
  token!: string;
  // Used to auto-enroll in master password reset
  resetPasswordKey?: string;
  // Required by the server alongside resetPasswordKey to prove the user consented to enrollment
  masterPasswordHash?: string;
  otp?: string;
}
