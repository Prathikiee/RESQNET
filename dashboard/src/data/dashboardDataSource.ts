import {
  createHttpDashboardDataSource,
  parseBackendDashboardPayload,
  parseSplitContractOverview,
} from "./backendSchema";
import { demoDashboardData } from "./demoData";
import type { DashboardDataSource } from "../types/dashboard";

export {
  createHttpDashboardDataSource,
  parseBackendDashboardPayload,
  parseSplitContractOverview,
};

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
  try {
    return createHttpDashboardDataSource(trimmed, fetchImpl);
  } catch (error: unknown) {
    const message =
      error instanceof Error ? error.message : "Configured RESQNET API base URL is invalid.";
    return {
      async getDashboardData() {
        throw new Error(message);
      },
    };
  }
}

export const dashboardDataSource: DashboardDataSource =
  resolveConfiguredDashboardDataSource();
