import { EventEmitter } from "node:events";
import http from "node:http";
import net, { isIPv4, isIPv6 } from "node:net";
import { hostname as machineHostname } from "node:os";

import { Router } from "@koa/router";
import { OptionValues } from "commander";
import * as koa from "koa";
import type { Context, Next } from "koa";
import * as koaBodyParser from "koa-bodyparser";
import * as koaJson from "koa-json";

import { LogService } from "@bitwarden/common/platform/abstractions/log.service";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { limitPerformanceMeasurements } from "@bitwarden/logging";

import { Response } from "../models/response";
import { OssServeConfigurator } from "../oss-serve-configurator";
import { ServiceContainer } from "../service-container/service-container";

export function buildServeAllowedHosts(
  hostname: string,
  port: number,
  extraHostnames: readonly string[] = [],
): Set<string> {
  const names = ["localhost", "127.0.0.1", "[::1]", hostname, ...extraHostnames];
  const entries = names.map((name) => `${name}:${port}`);
  if (port === 80 || port === 443) {
    entries.push(...names);
  }
  return new Set(entries.map((entry) => entry.toLowerCase()));
}

/**
 * Host check for `--hostname all`. The server is reachable on every local address, so any IP
 * literal is accepted, but DNS names are limited to `localhost`, the machine hostname and
 * `extraHostnames`. A DNS rebinding page always sends its own DNS name as the Host.
 */
export function buildServeAllInterfacesHostCheck(
  port: number,
  localHostname: string,
  extraHostnames: readonly string[] = [],
): (host: string) => boolean {
  const allowedNames = new Set(
    ["localhost", localHostname, ...extraHostnames]
      .filter((name) => !Utils.isNullOrEmpty(name))
      .map((name) => name.toLowerCase()),
  );
  return (host) => {
    const match = /^(\[[^\]]+\]|[^:[\]]+)(?::(\d+))?$/.exec(host.toLowerCase());
    if (match == null) {
      return false;
    }
    const [, name, hostPort] = match;
    const portAllowed =
      hostPort === undefined ? port === 80 || port === 443 : Number(hostPort) === port;
    const nameAllowed =
      allowedNames.has(name) || isIPv4(name) || (name.startsWith("[") && isIPv6(name.slice(1, -1)));
    return portAllowed && nameAllowed;
  };
}

function rejectIfHostNotAllowed(
  ctx: Context,
  isHostAllowed: (host: string) => boolean,
  logService: LogService,
): boolean {
  if (isHostAllowed(ctx.headers.host ?? "")) {
    return false;
  }
  ctx.status = 403;
  logService.warning(`Blocking request with disallowed Host "${ctx.headers.host ?? "(missing)"}"`);
  return true;
}

function rejectIfOriginPresent(ctx: Context, logService: LogService): boolean {
  if (ctx.headers.origin === undefined) {
    return false;
  }
  ctx.status = 403;
  logService.warning(
    `Blocking request from "${
      Utils.isNullOrEmpty(ctx.headers.origin) ? "(Origin header value missing)" : ctx.headers.origin
    }"`,
  );
  return true;
}

export function buildOriginProtectionMiddleware(opts: {
  protectOrigin: boolean;
  isHostAllowed: (host: string) => boolean;
  logService: LogService;
}): (ctx: Context, next: Next) => Promise<void> {
  return async (ctx, next) => {
    if (opts.protectOrigin) {
      // Guards are independent; order does not affect correctness.
      if (rejectIfHostNotAllowed(ctx, opts.isHostAllowed, opts.logService)) {
        return;
      }
      if (rejectIfOriginPresent(ctx, opts.logService)) {
        return;
      }
    }
    await next();
  };
}

/** Resolves when the server stops, so `serve` stays pending while it is serving. */
export function untilStopped(source: EventEmitter, description: string): Promise<Response> {
  return new Promise((resolve) => {
    source.once("error", (error: Error) =>
      resolve(Response.error(`Cannot serve on ${description}: ${error.message}`)),
    );
    source.once("close", () => resolve(Response.success()));
  });
}

export class ServeCommand {
  constructor(
    protected serviceContainer: ServiceContainer,
    protected serveConfigurator: OssServeConfigurator,
  ) {}

  async run(options: OptionValues): Promise<Response> {
    limitPerformanceMeasurements();
    const protectOrigin = !options.disableOriginProtection;
    const port = Number(options.port) || 8087;
    const hostname = options.hostname || "localhost";
    this.serviceContainer.logService.info(
      `Starting server on ${hostname}:${port} with ${
        protectOrigin ? "origin protection" : "no origin protection"
      }`,
    );

    const extraHostnames: string[] = options.allowedHost ?? [];
    let isHostAllowed: (host: string) => boolean;
    if (hostname === "all") {
      isHostAllowed = buildServeAllInterfacesHostCheck(port, machineHostname(), extraHostnames);
    } else {
      const allowedHosts = buildServeAllowedHosts(hostname, port, extraHostnames);
      isHostAllowed = (host) => allowedHosts.has(host.toLowerCase());
    }

    const server = new koa();
    const router = new Router();
    process.env.BW_SERVE = "true";
    process.env.BW_NOINTERACTION = "true";

    server
      .use(
        buildOriginProtectionMiddleware({
          protectOrigin,
          isHostAllowed,
          logService: this.serviceContainer.logService,
        }),
      )
      .use(koaBodyParser())
      .use(koaJson({ pretty: false, param: "pretty" }));

    await this.serveConfigurator.configureRouter(router);

    server.use(router.routes()).use(router.allowedMethods());

    if (hostname.startsWith("fd+connected://")) {
      const fd = parseInt(hostname.slice("fd+connected://".length));
      const httpServer = http.createServer(server.callback());
      const socket = new net.Socket({ fd: fd, readable: true, writable: true });
      // allow idle sockets, incomplete handshakes and slow requests
      httpServer.keepAliveTimeout = 0;
      httpServer.headersTimeout = 0;
      httpServer.timeout = 0;
      socket.pause();
      httpServer.emit("connection", socket);
      socket.resume(); // Let the HTTP parser start reading

      // A connected fd is a single connection, so serving ends with it.
      return await untilStopped(socket, hostname);
    }

    let description = hostname;
    let httpServer: http.Server;
    if (hostname.startsWith("fd+listening://")) {
      const fd = parseInt(hostname.slice("fd+listening://".length));
      httpServer = server.listen({ fd });
    } else if (hostname.startsWith("unix://")) {
      const socketPath = hostname.slice("unix://".length);
      httpServer = server.listen(socketPath);
    } else {
      description = hostname + ":" + port;
      httpServer = server.listen(port, hostname === "all" ? null : hostname);
    }

    httpServer.once("listening", () => {
      this.serviceContainer.logService.info("Listening on " + description);
    });

    return await untilStopped(httpServer, description);
  }
}
