import {
  createHttpDashboardDataSource,
  parseBackendDashboardPayload,
} from "./backendSchema";
import { demoDashboardData } from "./demoData";
import type { DashboardDataSource } from "../types/dashboard";

export { createHttpDashboardDataSource, parseBackendDashboardPayload };

export function resolveConfiguredDashboardDataSource(
  configuredApiBaseUrl: string | undefined = import.meta.env.VITE_RESQNET_API_BASE_URL,
  fetchImpl: typeof fetch = fetch,
): DashboardDataSource {
  const trimmed = configuredApiBaseUrl?.trim();
  if (!trimmed) {
    return {
      async getDashboardData() {
        return demoDashboardData;
      },
    };
  }
  return createHttpDashboardDataSource(trimmed, fetchImpl);
}

export const dashboardDataSource: DashboardDataSource =
  resolveConfiguredDashboardDataSource();
