import { randomBytes } from "node:crypto";
import { MiB, type Client, type Device, type DiskId, type Machine, type Network, type OciMachine, type OciPoint, type Point } from "virtax";
import { sanitizeInline } from "../scan/redact.js";
import { POINTSAFE_LABEL_KEY } from "./network.js";

const RUN_LABEL_KEY = "pointsafe/run";
export const OFFLINE_TARGET_MOUNT = "/mnt/pointsafe-target";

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
  /** Run id used on every clone/disk label, so leftover resources can be swept by label. */
  readonly runId: string;
  readonly bootDurationMs: number;
  readonly airGap: AirGapCheck;
  /** True when inspecting a copied Point disk from a separate clean trusted inspector VM. */
  readonly offlineDisk?: boolean;
}

export interface CleanupResult {
  readonly machineRemoved: boolean;
  readonly disksRemoved: number;
  readonly disksLeft: readonly DiskId[];
  readonly error?: string;
}

export interface SweepResult {
  readonly machinesRemoved: number;
  readonly disksRemoved: number;
  readonly errors: readonly string[];
}

function shortRunId(): string {
  return randomBytes(4).toString("hex");
}

function isOciPoint(point: Point): point is OciPoint {
  return point.kind === "oci";
}

/**
 * Verifies against the control-plane machine record that every attached network device
 * actually reports `egress === false`. Zero-net VMs have no network egress path.
 */
export function verifyCloneEgressDisabled(machine: OciMachine): boolean {
  const netDevices = machine.devices.filter((d) => d.kind === "net");
  return netDevices.every((d) => d.kind === "net" && d.egress === false);
}

function failureCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "failure" in err) {
    const failure = (err as { failure?: { code?: unknown } }).failure;
    if (failure && typeof failure.code === "string") return failure.code;
  }
  return undefined;
}

function errorText(err: unknown): string {
  return sanitizeInline(err instanceof Error ? err.message : String(err));
}

/** Returns true when the machine is gone, false when it still exists, undefined when unknown. */
async function isMachineGone(client: Client, machine: Machine): Promise<boolean | undefined> {
  try {
    await client.machine.get(machine);
    return false;
  } catch (err) {
    if (failureCode(err) === "no-such-machine") return true;
    return undefined;
  }
}

/**
 * Best-effort sweep of every resource labeled with a PointSafe run id. Used when
 * `machine.create` fails or is aborted after the cluster may already have created the
 * machine or a disk whose response never reached us.
 */
export async function sweepRunResources(client: Client, runId: string): Promise<SweepResult> {
  const errors: string[] = [];
  let machinesRemoved = 0;
  let disksRemoved = 0;
  const labels = { [RUN_LABEL_KEY]: runId };

  try {
    const machines = await client.machine.list({ labels });
    for (const m of machines) {
      const result = await cleanupClone(client, m, []);
      if (result.machineRemoved) machinesRemoved++;
      disksRemoved += result.disksRemoved;
      if (!result.machineRemoved) errors.push(`machine ${m.id} was not removed`);
    }
  } catch (err) {
    errors.push(`list machines: ${errorText(err)}`);
  }

  try {
    const disks = await client.disk.list({ labels });
    for (const d of disks) {
      try {
        await client.disk.remove(d.id);
        disksRemoved++;
      } catch (err) {
        if (failureCode(err) !== "no-such-disk") {
          errors.push(`disk ${d.id}: ${errorText(err)}`);
        }
      }
    }
  } catch (err) {
    errors.push(`list disks: ${errorText(err)}`);
  }

  return { machinesRemoved, disksRemoved, errors };
}

/**
 * Boots an ephemeral, strictly air-gapped (`egress: false`) clone of an OCI Virtax Point.
 * Follows Virtax's safe cloning sequence: waitForReady(point) -> disk.copy(boot + data) -> create_from_point.
 * Source Point and its frozen disks are never mutated. Any partially-created machine or copied
 * disk is cleaned up on failure, abort (SIGINT/SIGTERM), `calledOff`, or `overtaken`.
 */
export async function bootAirGappedClone(
  client: Client,
  pointRef: string | Point,
  network: Network,
  options: { label?: string; signal?: AbortSignal } = {},
): Promise<EphemeralClone> {
  const started = performance.now();
  const fetched = typeof pointRef === "string" ? await client.point.get(pointRef as never) : pointRef;
  const ready = await client.waitForReady(fetched, { ...(options.signal ? { signal: options.signal } : {}) });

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
  let cleanedUp = false;

  const cleanupRun = async () => {
    if (cleanedUp) return;
    cleanedUp = true;
    if (machine) {
      await cleanupAndSweep(client, machine, copiedDiskIds, runId).catch(() => {});
    } else {
      await sweepRunResources(client, runId).catch(() => {});
    }
  };

  try {
    const bootDisk = await client.disk.copy(
      bootDiskId,
      {
        name: `pointsafe-boot-${runId}`,
        labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", [RUN_LABEL_KEY]: runId },
      },
      { wait: true, ...(options.signal ? { signal: options.signal } : {}) },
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
            labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", [RUN_LABEL_KEY]: runId },
          },
          { wait: true, ...(options.signal ? { signal: options.signal } : {}) },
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
    // Also works for zero or multiple net devices and extra block disks.
    for (const dev of ready.shape.devices) {
      if (dev.kind === "net") {
        devices.push(
          client.machine.device.net({
            name: dev.name,
            network,
            egress: false,
          }),
        );
      }
    }

    const from = await client.image.point(ready, { disk: bootDisk, ...(options.signal ? { signal: options.signal } : {}) });
    const created = await client.machine.create(
      {
        name: `pointsafe-${options.label ?? "inspect"}-${runId}`,
        from,
        devices,
        labels: {
          [POINTSAFE_LABEL_KEY]: "ephemeral-clone",
          "pointsafe/source-point": ready.id,
          [RUN_LABEL_KEY]: runId,
        },
      },
      { wait: true, ...(options.signal ? { signal: options.signal } : {}) },
    );

    if (!("arrived" in created)) {
      const stuck = "calledOff" in created ? created.calledOff : created.overtaken;
      const reason = "calledOff" in created ? `${created.doing}: ${created.why}` : "overtaken before running";
      // The cluster may already have created the machine (and its disks) even though the boot
      // did not arrive. Remove that machine and every run-labeled disk before reporting failure.
      cleanedUp = true;
      const cleaned = await cleanupAndSweep(client, stuck, copiedDiskIds, runId);
      const incomplete = !cleaned.machineRemoved || cleaned.disksLeft.length > 0;
      throw new Error(
        `Failed to boot air-gapped clone of ${sanitizeInline(ready.id)}: ${reason}${incomplete ? " (cleanup incomplete)" : ""}`,
      );
    }

    machine = created.arrived as OciMachine;
    const bootDurationMs = Math.round(performance.now() - started);

    return {
      point: ready,
      machine,
      copiedDiskIds,
      runId,
      bootDurationMs,
      airGap: {
        egressConfiguredFalse: verifyCloneEgressDisabled(machine),
        networkId: network.id,
      },
    };
  } catch (err) {
    await cleanupRun();
    throw err;
  }
}

/**
 * Boots a clean, trusted inspector OCI VM (never booting the untrusted Point!) and attaches
 * a copy of the Point's boot disk (plus any extra block disks) at `OFFLINE_TARGET_MOUNT` so
 * inspection tools run strictly from the trusted inspector image.
 *
 * Source Point and its frozen disks are never mutated. Live `/proc` memory is intentionally
 * unavailable in this mode because no binary from the untrusted Point ever executes.
 */
export async function bootTrustedOfflineInspector(
  client: Client,
  pointRef: string | Point,
  network: Network,
  options: { label?: string; inspectorImage?: string; signal?: AbortSignal } = {},
): Promise<EphemeralClone> {
  const started = performance.now();
  const fetched = typeof pointRef === "string" ? await client.point.get(pointRef as never) : pointRef;
  const ready = await client.waitForReady(fetched, { ...(options.signal ? { signal: options.signal } : {}) });

  if (!isOciPoint(ready)) {
    throw new Error(`Point ${ready.id} is kind "${ready.kind}". PointSafe offline-disk mode currently supports OCI Points only.`);
  }

  const targetBootDiskId = ready.disks["boot"];
  if (!targetBootDiskId) {
    throw new Error(`Point ${ready.id} has no "boot" disk recorded.`);
  }

  const runId = shortRunId();
  const copiedDiskIds: DiskId[] = [];
  let machine: OciMachine | undefined;
  let cleanedUp = false;

  const cleanupRun = async () => {
    if (cleanedUp) return;
    cleanedUp = true;
    if (machine) {
      await cleanupAndSweep(client, machine, copiedDiskIds, runId).catch(() => {});
    } else {
      await sweepRunResources(client, runId).catch(() => {});
    }
  };

  try {
    // 1. Copy the untrusted Point's boot disk (never mutate or boot the original).
    const targetCopy = await client.disk.copy(
      targetBootDiskId,
      {
        name: `pointsafe-offline-target-${runId}`,
        labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", [RUN_LABEL_KEY]: runId },
      },
      { wait: true, ...(options.signal ? { signal: options.signal } : {}) },
    );
    copiedDiskIds.push(targetCopy.id);

    // 2. Provision a fresh clean trusted inspector boot disk from a known OCI image.
    const imageRef = options.inspectorImage?.trim() || "docker.io/library/alpine:3.21";
    const inspectorImg = await client.image.oci(imageRef, {
      name: `pointsafe-inspector-boot-${runId}`,
      labels: { [POINTSAFE_LABEL_KEY]: "ephemeral-disk", [RUN_LABEL_KEY]: runId },
      ...(options.signal ? { signal: options.signal } : {}),
    });
    copiedDiskIds.push(inspectorImg.disk);

    // 3. Attach the untrusted disk copy as a secondary block device on the air-gapped inspector.
    const devices: Device[] = [
      client.machine.device.block({
        name: "inspect-target",
        disk: targetCopy.id,
        mountAt: OFFLINE_TARGET_MOUNT,
      }),
      client.machine.device.net({
        name: "eth0",
        network,
        egress: false,
      }),
    ];

    const created = await client.machine.create(
      {
        name: `pointsafe-inspector-${options.label ?? "offline"}-${runId}`,
        from: inspectorImg,
        cpus: 1,
        memory: MiB(512),
        args: ["sh", "-c", "sleep 3600"],
        devices,
        labels: {
          [POINTSAFE_LABEL_KEY]: "ephemeral-clone",
          "pointsafe/source-point": ready.id,
          "pointsafe/mode": "offline-disk",
          [RUN_LABEL_KEY]: runId,
        },
      },
      { wait: true, ...(options.signal ? { signal: options.signal } : {}) },
    );

    if (!("arrived" in created)) {
      const stuck = "calledOff" in created ? created.calledOff : created.overtaken;
      const reason = "calledOff" in created ? `${created.doing}: ${created.why}` : "overtaken before running";
      cleanedUp = true;
      const cleaned = await cleanupAndSweep(client, stuck, copiedDiskIds, runId);
      const incomplete = !cleaned.machineRemoved || cleaned.disksLeft.length > 0;
      throw new Error(
        `Failed to boot trusted offline inspector for ${sanitizeInline(ready.id)}: ${reason}${incomplete ? " (cleanup incomplete)" : ""}`,
      );
    }

    machine = created.arrived as OciMachine;
    const bootDurationMs = Math.round(performance.now() - started);

    return {
      point: ready,
      machine,
      copiedDiskIds,
      runId,
      bootDurationMs,
      airGap: {
        egressConfiguredFalse: verifyCloneEgressDisabled(machine),
        networkId: network.id,
      },
      offlineDisk: true,
    };
  } catch (err) {
    await cleanupRun();
    throw err;
  }
}

/**
 * Stops and removes an ephemeral inspection clone along with all of its copied disks.
 * Leaves the original source Point completely untouched.
 *
 * Removes the machine without `{ disks: "all" }` so the control node's full `left` disk list is
 * never lost when a single `Disk.Remove` fails, and handles already-gone machines and partial
 * failures explicitly. Never throws: the caller always learns what was actually cleaned up.
 */
export async function cleanupClone(
  client: Client,
  machine: Machine,
  copiedDiskIds: readonly DiskId[] = [],
): Promise<CleanupResult> {
  let machineRemoved = false;
  let disksRemoved = 0;
  const disksLeft = new Set<DiskId>();
  const removedDisks = new Set<DiskId>();
  const errors: string[] = [];

  try {
    await client.machine.stop(machine, { force: true, wait: true });
  } catch {
    // May already be stopped or removed; proceed to removal attempt.
  }

  let leftFromRemove: readonly DiskId[] = [];
  try {
    // Call `machine.remove(machine)` without `{ disks: "all" }` so the SDK always returns the full
    // `left` disk list instead of throwing `disks-not-said` or aborting mid-loop on the first failing
    // `Disk.Remove` (which would hide remaining untracked disk IDs from us).
    const removed = await client.machine.remove(machine);
    machineRemoved = true;
    leftFromRemove = removed.left;
    for (const id of removed.left) disksLeft.add(id);
  } catch (err) {
    const code = failureCode(err);
    if (code === "no-such-machine") {
      machineRemoved = true;
    } else if (code === "disks-not-said") {
      const gone = await isMachineGone(client, machine);
      machineRemoved = gone !== false;
      if (!machineRemoved) errors.push(errorText(err));
    } else {
      const gone = await isMachineGone(client, machine);
      if (gone === true) machineRemoved = true;
      else errors.push(errorText(err));
    }
  }

  // Clean every disk we copied plus any disk the control said was left behind, even if it was
  // not in our tracked list (defends against partial SDK `disks: "all"` failures).
  const cleanupCandidates = new Set<DiskId>([...copiedDiskIds, ...leftFromRemove]);
  for (const id of cleanupCandidates) {
    if (removedDisks.has(id)) {
      disksLeft.delete(id);
      continue;
    }
    try {
      await client.disk.remove(id);
      removedDisks.add(id);
      disksRemoved++;
      disksLeft.delete(id);
    } catch (err) {
      const code = failureCode(err);
      if (code === "no-such-disk") {
        disksLeft.delete(id);
      } else {
        disksLeft.add(id);
        if (machineRemoved) errors.push(`disk ${id}: ${errorText(err)}`);
      }
    }
  }

  const leftover = !machineRemoved || disksLeft.size > 0;
  return {
    machineRemoved,
    disksRemoved,
    disksLeft: [...disksLeft],
    ...(errors.length > 0 && leftover ? { error: [...new Set(errors)].join("; ") } : {}),
  };
}

/**
 * Cleanup with a label-based sweep retry when the first pass could not remove the machine or
 * every disk (for example a partial SDK failure or a control answer that omitted disks).
 */
async function cleanupAndSweep(
  client: Client,
  machine: Machine,
  copiedDiskIds: readonly DiskId[],
  runId: string,
): Promise<CleanupResult> {
  const first = await cleanupClone(client, machine, copiedDiskIds);
  if (first.machineRemoved && first.disksLeft.length === 0) return first;

  let swept: SweepResult;
  try {
    swept = await sweepRunResources(client, runId);
  } catch (err) {
    swept = { machinesRemoved: 0, disksRemoved: 0, errors: [errorText(err)] };
  }
  // A second pass reconciles local state (no-such-machine / no-such-disk become clean)
  // and retries any untracked disks reported in `first.disksLeft` even if unlabeled.
  const allDiskIds = [...new Set<DiskId>([...copiedDiskIds, ...first.disksLeft])];
  const second = await cleanupClone(client, machine, allDiskIds);
  const errors = [...swept.errors, ...(second.error ? [second.error] : [])];
  const leftover = !second.machineRemoved || second.disksLeft.length > 0;
  return {
    machineRemoved: second.machineRemoved,
    disksRemoved: first.disksRemoved + swept.disksRemoved + second.disksRemoved,
    disksLeft: second.disksLeft,
    ...(leftover && errors.length > 0 ? { error: [...new Set(errors)].join("; ") } : {}),
  };
}

/** Cleanup helper for an already-booted clone, with sweep retry on partial failure. */
export async function cleanupCloneWithSweep(
  client: Client,
  clone: Pick<EphemeralClone, "machine" | "copiedDiskIds" | "runId">,
): Promise<CleanupResult> {
  return cleanupAndSweep(client, clone.machine, clone.copiedDiskIds, clone.runId);
}
