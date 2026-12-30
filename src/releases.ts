import { ConfidentialAIError } from "./errors.js";

const REPOSITORY = "Dstack-TEE/private-ai-gateway";
const GATEWAY_DOMAIN = "inference.phala.com";
const PUBLISHED_TO_ACCEPT = 2;

export interface Release {
  name: string;
  composeHash: string;
  mrtd: string;
  rtmr0: string;
  rtmr1: string;
  rtmr2: string;
}

interface GitHubRelease {
  tag_name: string;
  draft: boolean;
  prerelease: boolean;
  published_at: string;
  assets: { name: string; browser_download_url: string }[];
}

interface Measurements {
  schema?: string;
  release: string;
  domains?: string[];
  app: { compose_hash: string };
  os: { mrtd: string; rtmr0: string; rtmr1: string; rtmr2: string };
}

async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url, { signal: AbortSignal.timeout(15_000) });
  if (!response.ok) throw new Error(`${url} returned ${response.status}`);
  return (await response.json()) as T;
}

async function getMeasurements(release: GitHubRelease): Promise<Release | null> {
  const asset = release.assets.find((a) => a.name === "measurements.json");
  if (!asset) return null;
  const { schema, domains, app, os, release: name } = await getJson<Measurements>(asset.browser_download_url);
  if (schema !== "gateway-measurements/v2" || !domains?.includes(GATEWAY_DOMAIN)) return null;
  return { name, composeHash: app.compose_hash, mrtd: os.mrtd, rtmr0: os.rtmr0, rtmr1: os.rtmr1, rtmr2: os.rtmr2 };
}

/**
 * Loads the gateway releases Phala publishes on GitHub: the announced ones, the current one and
 * the one before it, since rollouts overlap.
 */
export async function fetchReleases(): Promise<Release[]> {
  try {
    const all = await getJson<GitHubRelease[]>(`https://api.github.com/repos/${REPOSITORY}/releases?per_page=50`);
    const stable = all.filter((r) => r.tag_name.startsWith("gateway-stable-") && !r.draft);
    const upcoming = stable.filter((r) => r.prerelease);
    const published = stable
      .filter((r) => !r.prerelease)
      .sort((a, b) => b.published_at.localeCompare(a.published_at))
      .slice(0, PUBLISHED_TO_ACCEPT);
    const releases = await Promise.all([...upcoming, ...published].map(getMeasurements));
    return releases.filter((r) => r !== null);
  } catch (cause) {
    throw new ConfidentialAIError("Couldn't load the published gateway releases from GitHub", "releases_unavailable", 503, { cause });
  }
}
