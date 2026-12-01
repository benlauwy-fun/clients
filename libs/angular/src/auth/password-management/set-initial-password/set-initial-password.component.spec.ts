import { ActivatedRoute, Router } from "@angular/router";
import { mock, MockProxy } from "jest-mock-extended";
import { BehaviorSubject, of } from "rxjs";

// This import has been flagged as unallowed for this class. It may be involved in a circular dependency loop.
// eslint-disable-next-line no-restricted-imports
import { PasswordInputResult } from "@bitwarden/auth/angular";
import { OrganizationApiServiceAbstraction } from "@bitwarden/common/admin-console/abstractions/organization/organization-api.service.abstraction";
import { PolicyApiServiceAbstraction } from "@bitwarden/common/admin-console/abstractions/policy/policy-api.service.abstraction";
import { PolicyService } from "@bitwarden/common/admin-console/abstractions/policy/policy.service.abstraction";
import { OrganizationAutoEnrollStatusResponse } from "@bitwarden/common/admin-console/models/response/organization-auto-enroll-status.response";
import { OrganizationKeysResponse } from "@bitwarden/common/admin-console/models/response/organization-keys.response";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { SsoLoginServiceAbstraction } from "@bitwarden/common/auth/abstractions/sso-login.service.abstraction";
import { LogoutService } from "@bitwarden/common/auth/logout";
import { ForceSetPasswordReason } from "@bitwarden/common/auth/models/domain/force-set-password-reason";
import { InternalMasterPasswordServiceAbstraction } from "@bitwarden/common/key-management/master-password/abstractions/master-password.service.abstraction";
import { MasterPasswordSalt } from "@bitwarden/common/key-management/master-password/types/master-password.types";
import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { LogService } from "@bitwarden/common/platform/abstractions/log.service";
import { ValidationService } from "@bitwarden/common/platform/abstractions/validation.service";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { SyncService } from "@bitwarden/common/platform/sync";
import { UserId } from "@bitwarden/common/types/guid";
import { AnonLayoutWrapperDataService, DialogService, ToastService } from "@bitwarden/components";
// This import has been flagged as unallowed for this class. It may be involved in a circular dependency loop.
// eslint-disable-next-line no-restricted-imports
import { AccountRecoveryTrustComponent } from "@bitwarden/key-management-ui";
// eslint-disable-next-line no-restricted-imports
import { DEFAULT_KDF_CONFIG } from "@bitwarden/legacy-crypto";

import { SetInitialPasswordComponent } from "./set-initial-password.component";
import { SetInitialPasswordService } from "./set-initial-password.service.abstraction";

describe("SetInitialPasswordComponent", () => {
  const userId = "userId" as UserId;
  const orgId = "orgId";
  const storedSsoIdentifier = "stored-sso-identifier";
  const orgPublicKeyB64 = "dHJ1c3RlZE9yZ1B1YmxpY0tleQ==";

  let activatedRoute: { queryParams: BehaviorSubject<Record<string, string>> };
  let dialogService: MockProxy<DialogService>;
  let masterPasswordService: MockProxy<InternalMasterPasswordServiceAbstraction>;
  let organizationApiService: MockProxy<OrganizationApiServiceAbstraction>;
  let setInitialPasswordService: MockProxy<SetInitialPasswordService>;
  let ssoLoginService: MockProxy<SsoLoginServiceAbstraction>;
  let validationService: MockProxy<ValidationService>;
  let trustDialogSpy: jest.SpyInstance;

  let sut: SetInitialPasswordComponent;

  const passwordInputResult = {
    newPassword: "newPassword123!",
    newPasswordHint: "",
    salt: "user@example.com" as MasterPasswordSalt,
    kdfConfig: DEFAULT_KDF_CONFIG,
  } as PasswordInputResult;

  const createSut = (reason: ForceSetPasswordReason) => {
    masterPasswordService.forceSetPasswordReason$.mockReturnValue(of(reason));
    const accountService = mock<AccountService>();
    accountService.activeAccount$ = of({ id: userId, email: "user@example.com" } as any);

    return new SetInitialPasswordComponent(
      accountService,
      activatedRoute as unknown as ActivatedRoute,
      mock<AnonLayoutWrapperDataService>(),
      dialogService,
      mock<I18nService>(),
      mock<LogoutService>(),
      mock<LogService>(),
      masterPasswordService,
      organizationApiService,
      mock<PolicyApiServiceAbstraction>(),
      mock<PolicyService>(),
      mock<Router>(),
      setInitialPasswordService,
      ssoLoginService,
      mock<SyncService>(),
      mock<ToastService>(),
      validationService,
    );
  };

  beforeEach(() => {
    activatedRoute = { queryParams: new BehaviorSubject({}) };
    dialogService = mock<DialogService>();
    masterPasswordService = mock<InternalMasterPasswordServiceAbstraction>();
    organizationApiService = mock<OrganizationApiServiceAbstraction>();
    setInitialPasswordService = mock<SetInitialPasswordService>();
    ssoLoginService = mock<SsoLoginServiceAbstraction>();
    validationService = mock<ValidationService>();

    ssoLoginService.getActiveUserOrganizationSsoIdentifier.mockResolvedValue(storedSsoIdentifier);
    organizationApiService.getAutoEnrollStatus.mockResolvedValue({
      id: orgId,
      resetPasswordEnabled: true,
    } as OrganizationAutoEnrollStatusResponse);
    organizationApiService.getKeys.mockResolvedValue({
      publicKey: orgPublicKeyB64,
    } as OrganizationKeysResponse);

    trustDialogSpy = jest
      .spyOn(AccountRecoveryTrustComponent, "open")
      .mockReturnValue({ closed: of(true) } as any);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it("prefers the SSO identifier stored at login over the identifier URL parameter", async () => {
    activatedRoute.queryParams.next({ identifier: "attacker-sso-identifier" });
    sut = createSut(ForceSetPasswordReason.SsoNewJitProvisionedUser);

    await sut.ngOnInit();

    expect(organizationApiService.getAutoEnrollStatus).toHaveBeenCalledWith(storedSsoIdentifier);
  });

  describe.each([
    {
      reason: ForceSetPasswordReason.SsoNewJitProvisionedUser,
      method: "initializePasswordJitPasswordUserV2Encryption" as const,
    },
    {
      reason: ForceSetPasswordReason.TdeUserWithoutPasswordHasPasswordResetPermission,
      method: "setInitialPasswordTdeUserWithPermission" as const,
    },
  ])("given account recovery auto enroll for $method", ({ reason, method }) => {
    beforeEach(async () => {
      sut = createSut(reason);
      await sut.ngOnInit();
    });

    it("shows the trust dialog and passes the confirmed key to the service", async () => {
      await sut["handlePasswordFormSubmit"](passwordInputResult);

      expect(trustDialogSpy).toHaveBeenCalledWith(dialogService, {
        name: storedSsoIdentifier,
        orgId,
        publicKey: Utils.fromB64ToArray(orgPublicKeyB64),
      });
      expect(setInitialPasswordService[method]).toHaveBeenCalledWith(
        expect.objectContaining({
          resetPasswordAutoEnroll: true,
          trustedOrgPublicKey: Utils.fromB64ToArray(orgPublicKeyB64),
        }),
        userId,
      );
    });

    it("does not set the password or enroll when the user does not trust the organization", async () => {
      trustDialogSpy.mockReturnValue({ closed: of(false) } as any);

      await sut["handlePasswordFormSubmit"](passwordInputResult);

      expect(setInitialPasswordService[method]).not.toHaveBeenCalled();
      expect(validationService.showError).toHaveBeenCalled();
    });
  });
});
