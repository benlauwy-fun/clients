import { mock } from "jest-mock-extended";
import type { Context, Next } from "koa";

import { LogService } from "@bitwarden/common/platform/abstractions/log.service";

import {
  buildOriginProtectionMiddleware,
  buildServeAllInterfacesHostCheck,
  buildServeAllowedHosts,
} from "./serve.command";

describe("buildOriginProtectionMiddleware", () => {
  const logService = mock<LogService>();
  const allowedHosts = new Set(["localhost:8087", "127.0.0.1:8087", "[::1]:8087"]);
  const isHostAllowed = (host: string) => allowedHosts.has(host.toLowerCase());
  const middleware = buildOriginProtectionMiddleware({
    protectOrigin: true,
    isHostAllowed,
    logService,
  });

  describe("when protectOrigin is true (default)", () => {
    it("blocks request with a non-empty Origin header (cross-origin fetch)", async () => {
      const ctx = mock<Context>({
        headers: { host: "127.0.0.1:8087", origin: "https://evil.example" },
      });
      const next = jest.fn<Promise<void>, []>();

      await middleware(ctx, next as unknown as Next);

      expect(ctx.status).toBe(403);
      expect(next).not.toHaveBeenCalled();
    });

    it("allows request with no Origin header and allowlisted Host", async () => {
      const ctx = mock<Context>({ headers: { host: "127.0.0.1:8087", origin: undefined } });
      const next = jest.fn<Promise<void>, []>().mockResolvedValue(undefined);

      await middleware(ctx, next as unknown as Next);

      expect(next).toHaveBeenCalled();
      expect(ctx.status).not.toBe(403);
    });

    it("blocks DNS-rebound request with disallowed Host and no Origin (THE FIX)", async () => {
      const ctx = mock<Context>({ headers: { host: "evil.example:8087", origin: undefined } });
      const next = jest.fn<Promise<void>, []>();

      await middleware(ctx, next as unknown as Next);

      expect(ctx.status).toBe(403);
      expect(next).not.toHaveBeenCalled();
    });

    it("performs case-insensitive Host comparison", async () => {
      const ctx = mock<Context>({ headers: { host: "LOCALHOST:8087", origin: undefined } });
      const next = jest.fn<Promise<void>, []>().mockResolvedValue(undefined);

      await middleware(ctx, next as unknown as Next);

      expect(next).toHaveBeenCalled();
      expect(ctx.status).not.toBe(403);
    });

    it("blocks request with missing Host header (no host key)", async () => {
      const ctx = mock<Context>({ headers: { host: undefined } });
      const next = jest.fn<Promise<void>, []>();

      await middleware(ctx, next as unknown as Next);

      expect(ctx.status).toBe(403);
      expect(next).not.toHaveBeenCalled();
    });
  });

  describe("when protectOrigin is false (--disable-origin-protection)", () => {
    it("passes through any request regardless of headers", async () => {
      const passThrough = buildOriginProtectionMiddleware({
        protectOrigin: false,
        isHostAllowed,
        logService,
      });
      const ctx = mock<Context>({
        headers: { host: "evil.example:8087", origin: "https://evil.example" },
      });
      const next = jest.fn<Promise<void>, []>().mockResolvedValue(undefined);

      await passThrough(ctx, next as unknown as Next);

      expect(next).toHaveBeenCalled();
    });
  });

  describe("with the --hostname all host check", () => {
    const allInterfaces = buildOriginProtectionMiddleware({
      protectOrigin: true,
      isHostAllowed: buildServeAllInterfacesHostCheck(8087, "workstation"),
      logService,
    });

    it("blocks DNS-rebound request with a foreign DNS name and no Origin", async () => {
      const ctx = mock<Context>({ headers: { host: "evil.example:8087", origin: undefined } });
      const next = jest.fn<Promise<void>, []>();

      await allInterfaces(ctx, next as unknown as Next);

      expect(ctx.status).toBe(403);
      expect(next).not.toHaveBeenCalled();
    });

    it("allows request to a LAN IP with no Origin", async () => {
      const ctx = mock<Context>({ headers: { host: "192.168.1.5:8087", origin: undefined } });
      const next = jest.fn<Promise<void>, []>().mockResolvedValue(undefined);

      await allInterfaces(ctx, next as unknown as Next);

      expect(next).toHaveBeenCalled();
      expect(ctx.status).not.toBe(403);
    });

    it("still blocks requests with an Origin header", async () => {
      const ctx = mock<Context>({
        headers: { host: "192.168.1.5:8087", origin: "https://evil.example" },
      });
      const next = jest.fn<Promise<void>, []>();

      await allInterfaces(ctx, next as unknown as Next);

      expect(ctx.status).toBe(403);
      expect(next).not.toHaveBeenCalled();
    });
  });
});

describe("buildServeAllInterfacesHostCheck", () => {
  const isHostAllowed = buildServeAllInterfacesHostCheck(8087, "WorkStation", ["bw-cli"]);

  it.each([
    "127.0.0.1:8087",
    "192.168.1.5:8087",
    "[::1]:8087",
    "[fe80::1]:8087",
    "localhost:8087",
    "LOCALHOST:8087",
    "workstation:8087",
    "bw-cli:8087",
  ])("allows %s", (host) => {
    expect(isHostAllowed(host)).toBe(true);
  });

  it.each([
    "evil.example:8087",
    "127.0.0.1.evil.example:8087",
    "localhost.evil.example:8087",
    "127.0.0.1:9999",
    "127.0.0.1",
    "localhost",
    "::1:8087",
    "[evil.example]:8087",
    "127.0.0.1:8087:8087",
    "",
  ])("blocks %s", (host) => {
    expect(isHostAllowed(host)).toBe(false);
  });

  it("allows hosts without a port on port 80 and 443", () => {
    expect(buildServeAllInterfacesHostCheck(80, "workstation")("10.0.0.2")).toBe(true);
    expect(buildServeAllInterfacesHostCheck(443, "workstation")("localhost")).toBe(true);
    expect(buildServeAllInterfacesHostCheck(80, "workstation")("evil.example")).toBe(false);
  });

  it("ignores an empty machine hostname", () => {
    expect(buildServeAllInterfacesHostCheck(8087, "")(":8087")).toBe(false);
  });
});

describe("buildServeAllowedHosts", () => {
  it("includes the configured hostname in the allowlist, normalized to lowercase", () => {
    const hosts = buildServeAllowedHosts("BWApi.MyDomain.COM", 80);
    expect(hosts.has("bwapi.mydomain.com:80")).toBe(true);
    expect(hosts.has("BWApi.MyDomain.COM:80")).toBe(false);
    // Port 80 is the http default; bare-host form must also be present
    expect(hosts.has("bwapi.mydomain.com")).toBe(true);
  });

  it("adds bare-host entries when port is 80 (http default)", () => {
    const hosts = buildServeAllowedHosts("bwapi.example", 80);
    expect(hosts.has("bwapi.example:80")).toBe(true);
    expect(hosts.has("bwapi.example")).toBe(true);
    expect(hosts.has("localhost")).toBe(true);
    expect(hosts.has("127.0.0.1")).toBe(true);
    expect(hosts.has("[::1]")).toBe(true);
  });

  it("adds bare-host entries when port is 443 (https default)", () => {
    const hosts = buildServeAllowedHosts("bwapi.example", 443);
    expect(hosts.has("bwapi.example:443")).toBe(true);
    expect(hosts.has("bwapi.example")).toBe(true);
    expect(hosts.has("localhost")).toBe(true);
    expect(hosts.has("127.0.0.1")).toBe(true);
    expect(hosts.has("[::1]")).toBe(true);
  });

  it("does NOT add bare-host entries for non-default ports", () => {
    const hosts = buildServeAllowedHosts("bwapi.example", 8087);
    expect(hosts.has("bwapi.example:8087")).toBe(true);
    expect(hosts.has("localhost:8087")).toBe(true);
    expect(hosts.has("127.0.0.1:8087")).toBe(true);
    expect(hosts.has("[::1]:8087")).toBe(true);
    expect(hosts.has("bwapi.example")).toBe(false);
    expect(hosts.has("localhost")).toBe(false);
    expect(hosts.has("127.0.0.1")).toBe(false);
    expect(hosts.has("[::1]")).toBe(false);
  });

  it("includes extra hostnames", () => {
    const hosts = buildServeAllowedHosts("localhost", 8087, ["BW-CLI"]);
    expect(hosts.has("bw-cli:8087")).toBe(true);
    expect(hosts.has("evil.example:8087")).toBe(false);
  });
});
