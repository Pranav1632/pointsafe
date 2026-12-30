import { randomBytes } from "node:crypto";
import type { Client, Device, DiskId, Machine, Network, OciMachine, OciPoint, Point } from "virtax";
import { POINTSAFE_LABEL_KEY } from "./network.js";

export interface AirGapCheck {
  readonly egressConfiguredFalse: boolean;
  readonly networkId: string;
  readonly dnsBlocked?: boolean;
  readonly outboundBlocked?: boolean;
}

export interface EphemeralClone {
  readonly point: OciPoint;
  readonly machine: OciMachine;
  readonly copiedDiskIds: readonly DiskId[];
  readonly bootDurationMs: number;
  readonly airGap: AirGapCheck;
}

export interface CleanupResult {
  readonly machineRemoved: boolean;
  readonly disksRemoved: number;
  readonly disksLeft: readonly DiskId[];
  readonly error?: string;
}

function shortRunId(): string {
  return randomBytes(4).toString("hex");
}

function isOciPoint(point: Point): point is OciPoint {
  return point.kind === "oci";
}

/**
 * Boots an ephemeral, strictly air-gapped (`egress: false`) clone of an OCI Virtax Point.
 * Follows Virtax's safe cloning sequence: waitForReady(point) -> disk.copy(boot + data) -> create_from_point.
 * Source Point and its frozen disks are never mutated.
 */
export async function bootAirGappedClone(
  client: Client,
  pointRef: string | Point,
  network: Network,
  options: { label?: string; signal?: AbortSignal } = {},
): Promise<EphemeralClone> {
  const started = performance.now();
  const fetched = typeof pointRef === "string" ? await client.point.get(pointRef as never) : pointRef;
  const ready = await client.waitForReady(fetched, { signal: options.signal });

  if (!isOciPoint(ready)) {
    throw new Error(`Point ${ready.id} is kind "${ready.kind}". PointSafe v0.1 currently inspects OCI microVM Points only.`);
  }

  const bootDiskId = ready.disks["boot"];
  if (!bootDiskId) {
    throw new Error(`Point ${ready.id} has no "boot" disk recorded.`);
  }

  const runId = shortRunId();
  const copiedDiskIds: DiskId[] = [];
  const devices: Device[] = [];
  let machine: OciMachine | undefined;

  try {
    const bootDisk = await client.disk.copy(
      bootDiskId,
      {
        name: `pointsafe-boot-${runId}`,
        labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", "pointsafe/run": runId },
      },
      { wait: true, signal: options.signal },
    );
    copiedDiskIds.push(bootDisk.id);

    for (const dev of ready.shape.devices) {
      if (dev.name === "boot") continue;
      if (dev.kind === "block") {
        const srcDisk = ready.disks[dev.name];
        if (!srcDisk) continue;
        const copied = await client.disk.copy(
          srcDisk,
          {
            name: `pointsafe-${dev.name}-${runId}`,
            labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", "pointsafe/run": runId },
          },
          { wait: true, signal: options.signal },
        );
        copiedDiskIds.push(copied.id);
        devices.push(
          client.machine.device.block({
            name: dev.name,
            disk: copied.id,
            ...(dev.mountAt ? { mountAt: dev.mountAt } : {}),
          }),
        );
      }
    }

    // Match the Point's exact network device names (Virtax requires device alignment with the Point)
    // and place every net device onto the isolated inspection network with `egress: false`.
    let netCount = 0;
    for (const dev of ready.shape.devices) {
      if (dev.kind === "net") {
        devices.push(
          client.machine.device.net({
            name: dev.name,
            network,
            egress: false,
          }),
        );
        netCount++;
      }
    }
    // Note: if the Point had no net devices, it is inherently offline.
    void netCount;

    const from = await client.image.point(ready, { disk: bootDisk, signal: options.signal });
    const created = await client.machine.create(
      {
        name: `pointsafe-${options.label ?? "inspect"}-${runId}`,
        from,
        devices,
        labels: {
          [POINTSAFE_LABEL_KEY]: "ephemeral-clone",
          "pointsafe/source-point": ready.id,
          "pointsafe/run": runId,
        },
      },
      { wait: true, signal: options.signal },
    );

    if (!("arrived" in created)) {
      const reason = "calledOff" in created ? `${created.doing}: ${created.why}` : "overtaken before running";
      throw new Error(`Failed to boot air-gapped clone of ${ready.id}: ${reason}`);
    }

    machine = created.arrived as OciMachine;
    const bootDurationMs = Math.round(performance.now() - started);

    return {
      point: ready,
      machine,
      copiedDiskIds,
      bootDurationMs,
      airGap: {
        egressConfiguredFalse: true,
        networkId: network.id,
      },
    };
  } catch (err) {
    // Best-effort cleanup of any resources created before the failure.
    if (machine) {
      await cleanupClone(client, machine, copiedDiskIds);
    } else {
      for (const diskId of copiedDiskIds) {
        await client.disk.remove(diskId).catch(() => {});
      }
    }
    throw err;
  }
}

/**
 * Stops and removes an ephemeral inspection clone along with all of its copied disks.
 * Leaves the original source Point completely untouched.
 */
export async function cleanupClone(
  client: Client,
  machine: Machine,
  copiedDiskIds: readonly DiskId[] = [],
): Promise<CleanupResult> {
  let machineRemoved = false;
  let disksRemoved = 0;
  const disksLeft: DiskId[] = [];
  let error: string | undefined;

  try {
    try {
      await client.machine.stop(machine, { force: true, wait: true });
    } catch {
      // May already be stopped; proceed to removal attempt.
    }

    const removed = await client.machine.remove(machine, { disks: "all" });
    machineRemoved = true;
    disksRemoved = removed.disks.length;
    disksLeft.push(...removed.left);

    // Double-check any copied disks we tracked explicitly in case remove({ disks: "all" }) missed one.
    const removedSet = new Set<string>(removed.disks);
    for (const id of copiedDiskIds) {
      if (removedSet.has(id)) continue;
      if (disksLeft.includes(id)) {
        try {
          await client.disk.remove(id);
          disksRemoved++;
          const idx = disksLeft.indexOf(id);
          if (idx >= 0) disksLeft.splice(idx, 1);
        } catch {
          // Leave in disksLeft for visibility.
        }
      }
    }
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  }

  return { machineRemoved, disksRemoved, disksLeft, ...(error ? { error } : {}) };
}
