// FIXME: Update this file to be type safe and remove this and next line
// @ts-strict-ignore
import { ImportResult } from "../models/import-result";

import { BaseImporter } from "./base-importer";
import { Importer } from "./importer";

export class StickyPasswordXmlImporter extends BaseImporter implements Importer {
  parse(data: string): Promise<ImportResult> {
    const result = new ImportResult();
    const doc = this.parseXml(data);
    if (doc == null) {
      result.success = false;
      return Promise.resolve(result);
    }

    const accountsByLoginId = new Map<string, Element>();
    doc
      .querySelectorAll("root > Database > Accounts > Account > LoginLinks > Login")
      .forEach((link) => {
        const sourceLoginId = link.getAttribute("SourceLoginID");
        if (sourceLoginId != null && !accountsByLoginId.has(sourceLoginId)) {
          accountsByLoginId.set(sourceLoginId, link.parentElement.parentElement);
        }
      });

    const groupsById = new Map<string, Element>();
    doc.querySelectorAll("root > Database > Groups > Group").forEach((group) => {
      const id = group.getAttribute("ID");
      if (id != null && !groupsById.has(id)) {
        groupsById.set(id, group);
      }
    });

    const loginNodes = doc.querySelectorAll("root > Database > Logins > Login");
    Array.from(loginNodes).forEach((loginNode) => {
      const accountId = loginNode.getAttribute("ID");
      if (this.isNullOrWhitespace(accountId)) {
        return;
      }

      // When a remark is entered, Sticky Password stores the remark in "Name" and
      // moves the login name to "RealName", so prefer "RealName" for the username.
      const realNameText = loginNode.getAttribute("RealName");
      const usernameText = this.isNullOrWhitespace(realNameText)
        ? loginNode.getAttribute("Name")
        : realNameText;
      const passwordText = loginNode.getAttribute("Password");
      let titleText: string = null;
      let linkText: string = null;
      let notesText: string = null;
      let groupId: string = null;
      let groupText: string = null;

      const account = accountsByLoginId.get(accountId);
      if (account != null) {
        titleText = account.getAttribute("Name");
        linkText = account.getAttribute("Link");
        groupId = account.getAttribute("ParentID");
        notesText = account.getAttribute("Comments");
        if (!this.isNullOrWhitespace(notesText)) {
          notesText = notesText.split("/n").join("\n");
        }
      }

      if (!this.isNullOrWhitespace(groupId)) {
        groupText = this.buildGroupText(groupsById, groupId);
        this.processFolder(result, groupText);
      }

      const cipher = this.initLoginCipher();
      cipher.name = this.getValueOrDefault(titleText, "--");
      cipher.notes = this.getValueOrDefault(notesText);
      cipher.login.username = this.getValueOrDefault(usernameText);
      cipher.login.password = this.getValueOrDefault(passwordText);
      cipher.login.uris = this.makeUriArray(linkText);
      this.cleanupCipher(cipher);
      result.ciphers.push(cipher);
    });

    if (this.organization) {
      this.moveFoldersToCollections(result);
    }

    result.success = true;
    return Promise.resolve(result);
  }

  buildGroupText(groupsById: Map<string, Element>, groupId: string): string {
    let groupText = "";
    const visited = new Set<string>();
    let group = groupsById.get(groupId);
    while (group != null && !visited.has(groupId)) {
      visited.add(groupId);
      if (!this.isNullOrWhitespace(groupText)) {
        groupText = "/" + groupText;
      }
      groupText = group.getAttribute("Name") + groupText;
      groupId = group.getAttribute("ParentID");
      group = groupsById.get(groupId);
    }
    return groupText;
  }
}
