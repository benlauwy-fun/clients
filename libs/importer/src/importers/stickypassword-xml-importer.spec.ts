import { mock } from "jest-mock-extended";

import { LogService } from "@bitwarden/common/platform/abstractions/log.service";

import { StickyPasswordXmlImporter } from "./stickypassword-xml-importer";

const xmlWithRemark = `<?xml version="1.0" encoding="utf-8"?>
<root>
  <Database>
    <Logins>
      <Login ID="1" Name="My remark" RealName="alice@example.com" Password="secret1" />
    </Logins>
    <Accounts>
      <Account Name="Example" Link="https://example.com" Comments="">
        <LoginLinks>
          <Login SourceLoginID="1" />
        </LoginLinks>
      </Account>
    </Accounts>
  </Database>
</root>`;

const xmlWithoutRemark = `<?xml version="1.0" encoding="utf-8"?>
<root>
  <Database>
    <Logins>
      <Login ID="2" Name="bob@example.com" Password="secret2" />
    </Logins>
    <Accounts>
      <Account Name="Other" Link="https://other.example" Comments="">
        <LoginLinks>
          <Login SourceLoginID="2" />
        </LoginLinks>
      </Account>
    </Accounts>
  </Database>
</root>`;

const xmlWithGroups = `<?xml version="1.0" encoding="utf-8"?>
<root>
  <Database>
    <Groups>
      <Group ID="10" Name="Work" ParentID="" />
      <Group ID="11" Name="Email" ParentID="10" />
    </Groups>
    <Logins>
      <Login ID="3" Name="carol@example.com" Password="secret3" />
    </Logins>
    <Accounts>
      <Account Name="Mail" Link="https://mail.example" ParentID="11" Comments="line1/nline2">
        <LoginLinks>
          <Login SourceLoginID="3" />
        </LoginLinks>
      </Account>
    </Accounts>
  </Database>
</root>`;

const xmlWithGroupCycle = `<?xml version="1.0" encoding="utf-8"?>
<root>
  <Database>
    <Groups>
      <Group ID="20" Name="A" ParentID="21" />
      <Group ID="21" Name="B" ParentID="20" />
    </Groups>
    <Logins>
      <Login ID="4" Name="dave@example.com" Password="secret4" />
    </Logins>
    <Accounts>
      <Account Name="Loop" Link="https://loop.example" ParentID="20" Comments="">
        <LoginLinks>
          <Login SourceLoginID="4" />
        </LoginLinks>
      </Account>
    </Accounts>
  </Database>
</root>`;

const selectorInjectionId =
  "&quot;]:not([a=&quot;\\&quot;+(globalThis.__stickyPwned=1)));}return r}//";

const xmlWithSelectorInjection = `<?xml version="1.0" encoding="utf-8"?>
<root>
  <Database>
    <Logins>
      <Login ID="${selectorInjectionId}" Name="eve@example.com" Password="secret5" />
      <Login ID="1" Name="frank@example.com" Password="secret6" />
    </Logins>
    <Accounts>
      <Account Name="Target" Link="https://target.example" Comments="">
        <LoginLinks>
          <Login SourceLoginID="1" />
        </LoginLinks>
      </Account>
    </Accounts>
  </Database>
</root>`;

describe("Sticky Password XML Importer", () => {
  it("uses RealName as username and Name as remark when a remark is present", async () => {
    const importer = new StickyPasswordXmlImporter(mock<LogService>());
    const result = await importer.parse(xmlWithRemark);
    expect(result.success).toBe(true);
    expect(result.ciphers.length).toBe(1);
    expect(result.ciphers[0].login.username).toBe("alice@example.com");
    expect(result.ciphers[0].login.password).toBe("secret1");
  });

  it("falls back to Name as username when RealName is absent", async () => {
    const importer = new StickyPasswordXmlImporter(mock<LogService>());
    const result = await importer.parse(xmlWithoutRemark);
    expect(result.success).toBe(true);
    expect(result.ciphers.length).toBe(1);
    expect(result.ciphers[0].login.username).toBe("bob@example.com");
    expect(result.ciphers[0].login.password).toBe("secret2");
  });

  it("builds nested folder names and converts note line breaks", async () => {
    const importer = new StickyPasswordXmlImporter(mock<LogService>());
    const result = await importer.parse(xmlWithGroups);
    expect(result.success).toBe(true);
    expect(result.folders.map((f) => f.name)).toEqual(["Work/Email", "Work"]);
    expect(result.ciphers[0].name).toBe("Mail");
    expect(result.ciphers[0].notes).toBe("line1\nline2");
  });

  it("stops on a group parent cycle", async () => {
    const importer = new StickyPasswordXmlImporter(mock<LogService>());
    const result = await importer.parse(xmlWithGroupCycle);
    expect(result.success).toBe(true);
    expect(result.folders.map((f) => f.name)).toEqual(["B/A", "B"]);
  });

  it("treats IDs as plain strings, not selector text", async () => {
    const importer = new StickyPasswordXmlImporter(mock<LogService>());
    const result = await importer.parse(xmlWithSelectorInjection);
    expect(result.success).toBe(true);
    expect((globalThis as any).__stickyPwned).toBeUndefined();
    expect(result.ciphers.map((c) => [c.name, c.login.username])).toEqual([
      ["--", "eve@example.com"],
      ["Target", "frank@example.com"],
    ]);
  });
});
