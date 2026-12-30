import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchReleases } from "../src/releases.js";

const measurements = (name: string) => ({
  schema: "gateway-measurements/v2",
  release: name,
  domains: ["inference.phala.com"],
  app: { compose_hash: `hash of ${name}` },
  os: { mrtd: "a", rtmr0: "b", rtmr1: "c", rtmr2: "d" },
});
const release = (tag_name: string, day: number, extra = {}) => ({
  tag_name,
  draft: false,
  prerelease: false,
  published_at: `2026-01-0${day}T00:00:00Z`,
  assets: [{ name: "measurements.json", browser_download_url: `https://github.com/${tag_name}` }],
  ...extra,
});

function publish(releases: object[], changes: Record<string, object> = {}) {
  vi.stubGlobal("fetch", async (url: string) => {
    if (url.startsWith("https://api.github.com/")) return Response.json(releases);
    const name = url.split("/").pop()!;
    return Response.json({ ...measurements(name), ...changes[name] });
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("fetchReleases", () => {
  it("accepts upcoming releases and the two latest published ones", async () => {
    publish([
      release("gateway-stable-1", 1),
      release("gateway-stable-3", 3),
      release("gateway-stable-2", 2),
      release("gateway-stable-4", 4, { prerelease: true }),
      release("gateway-stable-5", 5, { draft: true }),
      release("gateway-rapid-6", 6),
    ]);
    const releases = await fetchReleases();
    expect(releases.map((r) => r.name)).toEqual(["gateway-stable-4", "gateway-stable-3", "gateway-stable-2"]);
    expect(releases[0]).toEqual({ name: "gateway-stable-4", composeHash: "hash of gateway-stable-4", mrtd: "a", rtmr0: "b", rtmr1: "c", rtmr2: "d" });
  });

  it("skips releases it can't use", async () => {
    const names = ["gateway-stable-1", "gateway-stable-2", "gateway-stable-3", "gateway-stable-4"];
    publish(
      names.map((name, i) => release(name, i + 1, { prerelease: true, ...(i === 3 && { assets: [] }) })),
      { "gateway-stable-1": { schema: "gateway-measurements/v3" }, "gateway-stable-2": { domains: ["example.com"] } },
    );
    expect((await fetchReleases()).map((r) => r.name)).toEqual(["gateway-stable-3"]);
  });

  it("fails when GitHub can't be reached", async () => {
    vi.stubGlobal("fetch", async () => new Response("", { status: 403 }));
    await expect(fetchReleases()).rejects.toMatchObject({ code: "releases_unavailable", status: 503 });
  });
});
