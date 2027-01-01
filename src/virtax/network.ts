import { randomBytes } from "node:crypto";
import type { Client, Network } from "virtax";

export const POINTSAFE_LABEL_KEY = "pointsafe/role";

const AIRGAP_LABELS = { [POINTSAFE_LABEL_KEY]: "airgap" };

/**
 * Creates a unique private Virtax network dedicated to a single inspection clone so parallel
 * baseline and target clones can never communicate with each other over a shared network.
 */
export async function createPerCloneNetwork(
  client: Client,
  baseName: string,
  role: "baseline" | "target",
  runId: string = randomBytes(4).toString("hex"),
): Promise<{ network: Network; created: boolean }> {
  const safeBase = baseName.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 40) || "pointsafe-airgap";
  const name = `${safeBase}-${role}-${runId}`;
  const network = await client.network.create({
    name,
    labels: {
      ...AIRGAP_LABELS,
      "pointsafe/run": runId,
      "pointsafe/clone-role": role,
    },
  });
  return { network, created: true };
}

function failureCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "failure" in err) {
    const failure = (err as { failure?: { code?: unknown } }).failure;
    if (failure && typeof failure.code === "string") return failure.code;
  }
  return undefined;
}

async function findOurNetworkByName(client: Client, name: string): Promise<Network | undefined> {
  const existing = await client.network.list({ labels: AIRGAP_LABELS });
  return existing.find((n) => n.name === name);
}

/**
 * Finds or creates a dedicated private Virtax network for air-gapped Point inspections.
 * Every inspection clone joins this network with `egress: false`, which drops all
 * outbound traffic and returns NXDOMAIN for external DNS queries.
 *
 * Never hijacks an unrelated network: only a network with the exact requested name AND the
 * PointSafe air-gap label is reused. Concurrent creators racing on the same name are tolerated
 * by re-listing after `name-in-use`.
 */
export async function ensureInspectionNetwork(
  client: Client,
  name: string,
): Promise<{ network: Network; created: boolean }> {
  const match = await findOurNetworkByName(client, name);
  if (match) {
    return { network: match, created: false };
  }
  try {
    const network = await client.network.create({ name, labels: AIRGAP_LABELS });
    return { network, created: true };
  } catch (err) {
    if (failureCode(err) !== "name-in-use") throw err;
    // Another run (or an unrelated owner) took the name between list and create.
    for (let attempt = 0; attempt < 5; attempt++) {
      const raced = await findOurNetworkByName(client, name);
      if (raced) return { network: raced, created: false };
      await new Promise((resolve) => setTimeout(resolve, 50 * (attempt + 1)));
    }
    throw new Error(`Inspection network name "${name}" is already in use by a network not labeled PointSafe.`);
  }
}

/**
 * Removes the dedicated inspection network only when it is still ours and has no member
 * machines. The final `network.remove` is authoritative: if another clone joins between the
 * members read and the remove, Virtax rejects the removal with `network-in-use` and we return
 * false, so a network with members is never removed.
 */
export async function removeInspectionNetworkIfEmpty(client: Client, network: Network): Promise<boolean> {
  try {
    const current = await client.network.list({ labels: AIRGAP_LABELS });
    if (!current.some((n) => n.id === network.id && n.name === network.name)) return false;
    const members = await client.network.members(network);
    if (members.length > 0) return false;
    await client.network.remove(network);
    return true;
  } catch {
    return false;
  }
}
