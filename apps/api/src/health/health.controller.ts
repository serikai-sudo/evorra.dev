import { Controller, Get } from "@nestjs/common";

export type HealthResponse = {
  readonly status: "ok";
};

@Controller("health")
export class HealthController {
  @Get()
  public check(): HealthResponse {
    return { status: "ok" };
  }
}
