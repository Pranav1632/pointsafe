import type { Client, Network } from "virtax";

export const POINTSAFE_LABEL_KEY = "pointsafe/role";

/**
 * Finds or creates a dedicated private Virtax network for air-gapped Point inspections.
 * Every inspection clone joins this network with `egress: false`, which drops all
 * outbound traffic and returns NXDOMAIN for external DNS queries.
 */
export async function ensureInspectionNetwork(client: Client, name: string): Promise<{ network: Network; created: boolean }> {
  const existing = await client.network.list({ labels: { [POINTSAFE_LABEL_KEY]: "airgap" } });
  const match = existing.find((n) => n.name === name) ?? existing[0];
  if (match) {
    return { network: match, created: false };
  }
  const network = await client.network.create({
    name,
    labels: { [POINTSAFE_LABEL_KEY]: "airgap" },
  });
  return { network, created: true };
}

export async function removeInspectionNetworkIfEmpty(client: Client, network: Network): Promise<boolean> {
  try {
    const members = await client.network.members(network);
    if (members.length > 0) return false;
    await client.network.remove(network);
    return true;
  } catch {
    return false;
  }
}
