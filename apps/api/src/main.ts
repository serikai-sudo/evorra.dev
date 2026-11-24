import "reflect-metadata";

import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";

import { AppModule } from "./app.module";
import { readApiEnv } from "./env";

const CONTEXT = "Bootstrap";

async function bootstrap(): Promise<void> {
  const env = readApiEnv(process.env);
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  app.disable("x-powered-by");
  app.enableShutdownHooks();
  await app.listen(env.PORT, env.HOST);
  Logger.log(`API listening on http://${env.HOST}:${String(env.PORT)}`, CONTEXT);
}

bootstrap().catch((error: unknown) => {
  Logger.error(error instanceof Error ? error.message : "Unknown bootstrap failure", CONTEXT);
  process.exitCode = 1;
});
