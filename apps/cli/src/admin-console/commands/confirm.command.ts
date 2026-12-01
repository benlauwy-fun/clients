import * as inquirer from "inquirer";
import { firstValueFrom, map, switchMap } from "rxjs";

import {
  OrganizationUserApiService,
  OrganizationUserConfirmRequest,
  OrganizationUserDetailsResponse,
} from "@bitwarden/admin-console/common";
import { ApiService } from "@bitwarden/common/abstractions/api.service";
import { OrganizationUserStatusType } from "@bitwarden/common/admin-console/enums";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { getUserId } from "@bitwarden/common/auth/services/account.service";
import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { OrganizationId } from "@bitwarden/common/types/guid";
import { OrgKey } from "@bitwarden/common/types/key";
import { KeyService } from "@bitwarden/key-management";
// eslint-disable-next-line no-restricted-imports
import { EncryptService, LegacyCompatKeyService } from "@bitwarden/legacy-crypto";
import { EncString } from "@bitwarden/sdk-internal";

import { Response } from "../../models/response";

export class ConfirmCommand {
  constructor(
    private apiService: ApiService,
    private keyService: KeyService,
    private encryptService: EncryptService,
    private organizationUserApiService: OrganizationUserApiService,
    private accountService: AccountService,
    private i18nService: I18nService,
    private legacyCompatKeyService: LegacyCompatKeyService,
    private canInteract: boolean,
  ) {}

  async run(object: string, id: string, cmdOptions: Record<string, any>): Promise<Response> {
    if (id != null) {
      id = id.toLowerCase();
    }

    const normalizedOptions = new Options(cmdOptions);
    switch (object.toLowerCase()) {
      case "org-member":
        return await this.confirmOrganizationMember(id, normalizedOptions);
      default:
        return Response.badRequest("Unknown object.");
    }
  }

  private async confirmOrganizationMember(id: string, options: Options) {
    if (options.organizationId == null || options.organizationId === "") {
      return Response.badRequest("--organizationid <organizationid> required.");
    }
    if (!Utils.isGuid(id)) {
      return Response.badRequest("`" + id + "` is not a GUID.");
    }
    if (!Utils.isGuid(options.organizationId)) {
      return Response.badRequest("`" + options.organizationId + "` is not a GUID.");
    }
    try {
      const orgKey = await firstValueFrom(
        this.accountService.activeAccount$.pipe(
          getUserId,
          switchMap((userId) => this.keyService.orgKeys$(userId)),
          map((orgKeys) => orgKeys?.[options.organizationId as OrganizationId] ?? null),
        ),
      );

      if (orgKey == null) {
        throw new Error("No encryption key for this organization.");
      }
      const orgUser = await this.organizationUserApiService.getOrganizationUser(
        options.organizationId,
        id,
      );
      if (orgUser == null) {
        throw new Error("Member id does not exist for this organization.");
      }

      this.validateOrganizationUserStatus(orgUser);

      const publicKeyResponse = await this.apiService.getUserPublicKey(orgUser.userId);
      const publicKey = Utils.fromB64ToArray(publicKeyResponse.publicKey);
      const fingerprintError = await this.verifyFingerprint(
        orgUser.userId,
        publicKey,
        options.fingerprint,
      );
      if (fingerprintError != null) {
        return fingerprintError;
      }
      const key = await this.encryptService.encapsulateKeyUnsigned(orgKey, publicKey);
      const req = new OrganizationUserConfirmRequest();
      req.key = key.encryptedString;
      req.defaultUserCollectionName = await this.getEncryptedDefaultUserCollectionName(orgKey);
      await this.organizationUserApiService.postOrganizationUserConfirm(
        options.organizationId,
        id,
        req,
      );
      return Response.success();
    } catch (e) {
      return Response.error(e);
    }
  }

  private async verifyFingerprint(
    userId: string,
    publicKey: Uint8Array,
    expectedFingerprint: string | undefined,
  ): Promise<Response | null> {
    const fingerprint = (await this.legacyCompatKeyService.getFingerprint(userId, publicKey)).join(
      "-",
    );

    if (expectedFingerprint != null && expectedFingerprint !== "") {
      if (expectedFingerprint.trim().toLowerCase() !== fingerprint) {
        return Response.error(
          "The member's fingerprint phrase does not match --fingerprint. The member was not confirmed.",
        );
      }
      return null;
    }

    if (!this.canInteract) {
      return Response.badRequest(
        "--fingerprint <fingerprint> required. Ask the member for their fingerprint phrase " +
          "and pass it to verify their public key before confirming.",
      );
    }

    const answer: inquirer.Answers = await inquirer.createPromptModule({ output: process.stderr })({
      type: "confirm",
      name: "accepted",
      message:
        `The member's fingerprint phrase is: ${fingerprint}\n` +
        "Confirm only if it matches the phrase the member sees in their account. Continue?",
      default: false,
    });
    if (!answer.accepted) {
      return Response.error("Fingerprint phrase not accepted. The member was not confirmed.");
    }
    return null;
  }

  private async getEncryptedDefaultUserCollectionName(orgKey: OrgKey): Promise<EncString> {
    const defaultCollectionName = this.i18nService.t("myItemsV2");
    const encrypted = await this.encryptService.encryptString(defaultCollectionName, orgKey);
    if (encrypted.encryptedString == null) {
      throw new Error("Failed to encrypt default user collection name.");
    }
    return encrypted.encryptedString;
  }

  private validateOrganizationUserStatus(orgUser: OrganizationUserDetailsResponse): void {
    if (orgUser.status === OrganizationUserStatusType.Invited) {
      throw new Error("User must accept the invitation before they can be confirmed.");
    }

    if (orgUser.status === OrganizationUserStatusType.Confirmed) {
      throw new Error("User is already confirmed.");
    }

    if (orgUser.status === OrganizationUserStatusType.Revoked) {
      throw new Error("User is revoked and cannot be confirmed.");
    }

    if (orgUser.status !== OrganizationUserStatusType.Accepted) {
      throw new Error("User is not in a valid state to be confirmed.");
    }
  }
}

class Options {
  organizationId: string;
  fingerprint: string | undefined;

  constructor(passedOptions: Record<string, any>) {
    this.organizationId = passedOptions?.organizationid || passedOptions?.organizationId;
    this.fingerprint = passedOptions?.fingerprint;
  }
}
