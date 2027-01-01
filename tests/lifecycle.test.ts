import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { connect, type Client, type Machine, type OciMachine, type OciPoint } from "virtax";
import { control, Failed, type Control } from "virtax/testing";
import {
  bootAirGappedClone,
  bootTrustedOfflineInspector,
  cleanupClone,
  cleanupCloneWithSweep,
  OFFLINE_TARGET_MOUNT,
  verifyCloneEgressDisabled,
} from "../src/virtax/runner.js";
import {
  createPerCloneNetwork,
  ensureInspectionNetwork,
  POINTSAFE_LABEL_KEY,
  removeInspectionNetworkIfEmpty,
} from "../src/virtax/network.js";

type Bag = Record<string, any>;

function maps(control: Control): {
  machines: Map<string, Bag>;
  disks: Map<string, Bag>;
  networks: Map<string, Bag>;
  points: Map<string, Bag>;
} {
  const state = control.state as Bag;
  return {
    machines: state["machines"] as Map<string, Bag>,
    disks: state["disks"] as Map<string, Bag>,
    networks: state["networks"] as Map<string, Bag>,
    points: state["points"] as Map<string, Bag>,
  };
}

async function seedPoint(
  client: Client,
  name: string,
  options: { nets?: number; blocks?: number } = {},
): Promise<{ point: OciPoint; machine: Machine }> {
  const netCount = options.nets ?? 1;
  const blockCount = options.blocks ?? 0;
  const net = await client.network.create({ name: `${name}-seednet` });
  const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: `${name}-boot` });
  const devices = [];
  for (let i = 0; i < netCount; i++) {
    devices.push(client.machine.device.net({ name: `eth${i}`, network: net }));
  }
  for (let i = 0; i < blockCount; i++) {
    const disk = await client.disk.create({ size: 1024 * 1024, name: `${name}-data${i}` });
    devices.push(client.machine.device.block({ name: `data${i}`, disk }));
  }
  const created = await client.machine.create({ name, from: boot, devices }, { wait: true });
  if (!("arrived" in created)) throw new Error("seed VM failed");
  const point = (await client.machine.capture(
    created.arrived,
    { name: `${name}-point` },
    { wait: true },
  )) as OciPoint;
  return { point, machine: created.arrived };
}

/** Installs a custom Machine.Create handler that records machines in the fake state. */
function customCloneFactory(
  getFake: () => Control,
  mode: "calledOff" | "overtaken" | "throw",
): (call: { request: Bag }) => Bag {
  let seeds = 0;
  return (call) => {
    const request = call.request;
    const labels = request["described"]?.["labels"]?.["labels"] ?? {};
    const isClone = labels["pointsafe/run"] !== undefined;
    if (isClone && mode === "throw") {
      throw new Failed("unavailable", "simulated create failure", {});
    }
    const oci = request["start"]?.["oci"] ?? {};
    const size = oci["size"] ?? {};
    const cpus = size["cpus"] ?? 1;
    const memory = size["memory"] ?? 1024 ** 3;
    const id = isClone ? `mch_custom_${mode}` : `mch_custom_seed_${++seeds}`;
    const made = { seconds: 1, nanos: 0 };
    const machine = {
      id,
      on: "worker-1",
      phase: "PHASE_RUNNING",
      wanted: isClone && mode === "overtaken" ? "PHASE_STOPPED" : "PHASE_RUNNING",
      made,
      name: request["described"]?.["name"] ?? "",
      labels,
      tags: request["described"]?.["tags"]?.["tags"] ?? [],
      shape: {
        kind: "KIND_OCI",
        cpus,
        memory,
        most: size["most"] ?? { cpus, memory },
        devices: [
          { block: { name: "boot", disk: oci["disk"] } },
          ...(request["devices"] ?? []),
        ],
      },
      inside: oci["inside"] ?? {},
      needs: { architecture: "ARCHITECTURE_X86_64" },
      ...(isClone && mode === "calledOff"
        ? { called_off: { doing: "DOING_START", why: "test call-off", at: made } }
        : {}),
    };
    maps(getFake()).machines.set(id, machine);
    return machine;
  };
}

describe("PointSafe Virtax lifecycle hardening (wire-level fake)", () => {
  it("cleans tracked disks when Machine.Remove omits them (disks-not-said contract)", async () => {
    let fake!: Control;
    fake = await control({
      handlers: {
        "Machine.Remove": (call: { request: Bag }) => {
          const m = maps(fake).machines.get(call.request["machine"]);
          if (!m) throw new Failed("missing", "no such machine", { machine: call.request["machine"] });
          maps(fake).machines.delete(m["id"]);
          // Emulate the cluster answer with no disk list; the SDK will throw disks-not-said.
          return { removed: m["id"], left: [] };
        },
      },
    });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const net = await client.network.create({ name: "cleanup-seednet" });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "cleanup-boot" });
      const m = await client.machine.create(
        { name: "cleanup-vm", from: boot, devices: [client.machine.device.net({ name: "eth0", network: net })] },
        { wait: true },
      );
      if (!("arrived" in m)) throw new Error("seed VM failed");
      const copied = await client.disk.create({ size: 1024 * 1024, name: "copied-disk" });

      const result = await cleanupClone(client, m.arrived, [copied.id]);
      assert.equal(result.machineRemoved, true);
      assert.equal(result.disksLeft.length, 0);
      assert.ok(!maps(fake).machines.has(m.arrived.id), "machine should be gone");
      assert.ok(!maps(fake).disks.has(copied.id), "tracked copied disk should be removed explicitly");
      assert.equal(result.error, undefined);
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("reports partial disk removal failures and recovers through label sweep retry", async () => {
    let fake!: Control;
    let failuresLeft = 0;
    let targetDisk = "";
    fake = await control({
      handlers: {
        "Disk.Remove": (call: { request: Bag }) => {
          const id = call.request["disk"] as string;
          if (id === targetDisk && failuresLeft > 0) {
            failuresLeft--;
            throw new Failed("unavailable", "simulated disk removal failure", { disk: id });
          }
          if (!maps(fake).disks.has(id)) {
            throw new Failed("missing", "no such disk", { disk: id });
          }
          maps(fake).disks.delete(id);
          return { removed: id };
        },
      },
    });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const net = await client.network.create({ name: "partial-seednet" });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "partial-boot" });
      const boot2 = await client.image.oci("docker.io/library/alpine:3.21", { name: "partial-boot-2" });
      const runId = "feedc0de";
      const m = await client.machine.create(
        { name: "partial-vm", from: boot, devices: [client.machine.device.net({ name: "eth0", network: net })] },
        { wait: true },
      );
      if (!("arrived" in m)) throw new Error("seed VM failed");
      const copied = await client.disk.create({
        size: 1024 * 1024,
        name: "flaky-copied-disk",
      });
      targetDisk = copied.id;

      // One failed disk removal is reported honestly by the single-pass cleanup.
      failuresLeft = 1;
      const first = await cleanupClone(client, m.arrived, [copied.id]);
      assert.equal(first.machineRemoved, true);
      assert.deepEqual(first.disksLeft, [copied.id]);
      assert.match(first.error ?? "", /flaky-copied-disk|simulated disk removal failure|disk dsk_/);

      // Reset the machine scenario and verify cleanupCloneWithSweep retries via the label sweep.
      const m2 = await client.machine.create(
        { name: "partial-vm-2", from: boot2, devices: [] },
        { wait: true },
      );
      if (!("arrived" in m2)) throw new Error("second seed VM failed");
      const copied2 = await client.disk.create({
        size: 1024 * 1024,
        name: "flaky-copied-disk-2",
        labels: { "pointsafe/run": runId },
      });
      targetDisk = copied2.id;
      failuresLeft = 2;
      const recovered = await cleanupCloneWithSweep(client, {
        machine: m2.arrived as OciMachine,
        copiedDiskIds: [copied2.id],
        runId,
      });
      assert.equal(recovered.machineRemoved, true);
      assert.deepEqual(recovered.disksLeft, []);
      assert.equal(recovered.error, undefined);
      assert.ok(!maps(fake).machines.has(m2.arrived.id));
      assert.ok(!maps(fake).disks.has(copied2.id));
      // The first failed disk remains in the fake state (no run label) and is visible as a leftover.
      assert.ok(maps(fake).disks.has(copied.id));
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("retries untracked disks reported in first Machine.Remove `left` during sweep retry", async () => {
    let fakeLeft!: Control;
    let failuresLeft = 1;
    let removedLeftOnce = false;
    let unlabeledLeftId = "";
    fakeLeft = await control({
      handlers: {
        "Machine.Remove": (call: { request: Bag }) => {
          const mRec = maps(fakeLeft).machines.get(call.request["machine"]);
          if (!mRec) throw new Failed("missing", "no such machine", { machine: call.request["machine"] });
          maps(fakeLeft).machines.delete(mRec["id"]);
          if (!removedLeftOnce) {
            removedLeftOnce = true;
            return { removed: mRec["id"], disks: [], left: [unlabeledLeftId] };
          }
          return { removed: mRec["id"], disks: [], left: [] };
        },
        "Disk.Remove": (call: { request: Bag }) => {
          const id = call.request["disk"] as string;
          if (id === unlabeledLeftId && failuresLeft > 0) {
            failuresLeft--;
            throw new Failed("unavailable", "transient left disk failure", { disk: id });
          }
          if (!maps(fakeLeft).disks.has(id)) throw new Failed("missing", "no such disk", { disk: id });
          maps(fakeLeft).disks.delete(id);
          return { removed: id };
        },
      },
    });
    const clientLeft = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const bootL = await clientLeft.image.oci("docker.io/library/alpine:3.21", { name: "left-boot" });
      const mL = await clientLeft.machine.create({ name: "left-vm", from: bootL, devices: [] }, { wait: true });
      if (!("arrived" in mL)) throw new Error("left seed VM failed");
      const orphan = await clientLeft.disk.create({ size: 1024 * 1024, name: "orphan-no-label" });
      unlabeledLeftId = orphan.id;

      const leftRecovered = await cleanupCloneWithSweep(clientLeft, {
        machine: mL.arrived as OciMachine,
        copiedDiskIds: [],
        runId: "abcd1234",
      });
      assert.equal(leftRecovered.machineRemoved, true);
      assert.deepEqual(leftRecovered.disksLeft, []);
      assert.equal(leftRecovered.error, undefined);
      assert.ok(!maps(fakeLeft).disks.has(unlabeledLeftId), "untracked left disk must be removed on pass 2");
    } finally {
      await clientLeft.close();
      await fakeLeft.close();
    }
  });

  it("cleans the stuck machine and copied disks after calledOff and overtaken waits", async () => {
    for (const mode of ["calledOff", "overtaken"] as const) {
      let fake!: Control;
      fake = await control({ handlers: { "Machine.Create": customCloneFactory(() => fake, mode) as never } });
      const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
      try {
        const { point } = await seedPoint(client, `seed-${mode}`, { blocks: 1 });
        const inspection = await client.network.create({ name: `inspect-${mode}` });
        const machinesBefore = maps(fake).machines.size;
        const disksBefore = maps(fake).disks.size;

        await assert.rejects(
          () => bootAirGappedClone(client, point.id, inspection, { label: "target" }),
          new RegExp(mode === "calledOff" ? "test call-off|called off" : "overtaken before running"),
        );

        assert.equal(maps(fake).machines.size, machinesBefore, `${mode}: leaked machine`);
        assert.equal(maps(fake).disks.size, disksBefore, `${mode}: leaked copied disk`);
        const leftoverRunDisks = [...maps(fake).disks.values()].filter(
          (d) => d["labels"]?.["pointsafe/run"] !== undefined,
        );
        assert.deepEqual(leftoverRunDisks, [], `${mode}: run-labeled disk left behind`);
      } finally {
        await client.close();
        await fake.close();
      }
    }
  });

  it("sweeps copied boot/extra disks when Machine.Create throws before returning a machine", async () => {
    let fake!: Control;
    fake = await control({ handlers: { "Machine.Create": customCloneFactory(() => fake, "throw") as never } });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const { point } = await seedPoint(client, "seed-create-fail", { blocks: 2 });
      const inspection = await client.network.create({ name: "inspect-fail" });
      const disksBefore = maps(fake).disks.size;
      await assert.rejects(
        () => bootAirGappedClone(client, point.id, inspection, { label: "target" }),
        /simulated create failure/,
      );
      assert.equal(maps(fake).disks.size, disksBefore, "extra/boot copied disks must be swept after create failure");
      assert.equal(
        [...maps(fake).disks.values()].filter((d) => d["labels"]?.["pointsafe/run"] !== undefined).length,
        0,
      );
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("clones extra disks and zero/multiple net devices onto the air-gapped network, then cleans up", async () => {
    let fake!: Control;
    fake = await control();
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const inspection = (
        await ensureInspectionNetwork(client, "pointsafe-test-airgap")
      ).network;

      // Two block disks + two network devices, all copied/attached by exact name with egress disabled.
      const multi = await seedPoint(client, "seed-multi", { nets: 2, blocks: 2 });
      const machinesBefore = maps(fake).machines.size;
      const disksBefore = maps(fake).disks.size;
      const clone = await bootAirGappedClone(client, multi.point.id, inspection, { label: "multi" });
      const netDevices = clone.machine.devices.filter((d) => d.kind === "net");
      const blockDevices = clone.machine.devices.filter((d) => d.kind === "block");
      assert.equal(netDevices.length, 2);
      assert.deepEqual(netDevices.map((d) => d.name).sort(), ["eth0", "eth1"]);
      for (const d of netDevices) {
        if (d.kind === "net") {
          assert.equal(d.network, inspection.id);
          assert.equal(d.egress, false);
        }
      }
      assert.deepEqual(blockDevices.map((d) => d.name).sort(), ["boot", "data0", "data1"]);
      assert.equal(clone.copiedDiskIds.length, 3);
      const cleaned = await cleanupCloneWithSweep(client, clone);
      assert.equal(cleaned.machineRemoved, true);
      assert.deepEqual(cleaned.disksLeft, []);
      assert.equal(maps(fake).machines.size, machinesBefore);
      assert.equal(maps(fake).disks.size, disksBefore);

      // A Point with zero net devices also boots and cleans up.
      const zero = await seedPoint(client, "seed-zero-net", { nets: 0, blocks: 0 });
      const machinesBeforeZero = maps(fake).machines.size;
      const disksBeforeZero = maps(fake).disks.size;
      const zeroClone = await bootAirGappedClone(client, zero.point.id, inspection, { label: "zero" });
      assert.equal(zeroClone.machine.devices.filter((d) => d.kind === "net").length, 0);
      const zeroCleaned = await cleanupCloneWithSweep(client, zeroClone);
      assert.equal(zeroCleaned.machineRemoved, true);
      assert.deepEqual(zeroCleaned.disksLeft, []);
      assert.equal(maps(fake).machines.size, machinesBeforeZero);
      assert.equal(maps(fake).disks.size, disksBeforeZero);
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("ensureInspectionNetwork reuses only exact-name PointSafe-labeled networks and handles name races", async () => {
    let fake!: Control;
    let createAttempts = 0;
    let conflictWithLabeled = false;
    let raceName: string | undefined;
    fake = await control({
      handlers: {
        "Network.Create": (call: { request: Bag }) => {
          const name = call.request["described"]?.["name"] ?? "";
          if (raceName !== undefined && name === raceName) {
            raceName = undefined;
            // A concurrent run created the labeled network just before our create arrived.
            const raced = {
              id: "net_raced_by_other",
              name,
              labels: { [POINTSAFE_LABEL_KEY]: "airgap" },
              tags: [],
              made: { seconds: 1, nanos: 0 },
            };
            maps(fake).networks.set(raced.id, raced);
            throw new Failed("conflict", "the machine has a block or a net of this name already", {});
          }
          createAttempts++;
          if (conflictWithLabeled) {
            throw new Failed("conflict", "the machine has a block or a net of this name already", {});
          }
          const id = `net_created_${createAttempts}`;
          const net = {
            id,
            name,
            labels: call.request["described"]?.["labels"]?.["labels"] ?? {},
            tags: call.request["described"]?.["tags"]?.["tags"] ?? [],
            made: { seconds: 1, nanos: 0 },
          };
          maps(fake).networks.set(id, net);
          return net;
        },
      },
    });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const first = await ensureInspectionNetwork(client, "ps-net");
      assert.equal(first.created, true);
      assert.deepEqual(first.network.labels, { [POINTSAFE_LABEL_KEY]: "airgap" });
      const second = await ensureInspectionNetwork(client, "ps-net");
      assert.equal(second.created, false);
      assert.equal(second.network.id, first.network.id);
      assert.equal(createAttempts, 1);

      // Same name but not labeled PointSafe: never reused; a differently named labeled network is ignored.
      const foreign = await client.network.create({ name: "foreign-net" });
      const oursOther = await ensureInspectionNetwork(client, "our-other-net");
      assert.notEqual(oursOther.network.id, foreign.id);
      const forOther = await client.network.create({ name: "ps-other", labels: { [POINTSAFE_LABEL_KEY]: "airgap" } });
      assert.notEqual(forOther.id, first.network.id);

      // Another labeled network whose name differs is not confused with the requested one.
      const other = await client.network.create({
        name: "other-airgap-name",
        labels: { [POINTSAFE_LABEL_KEY]: "airgap" },
      });
      const otherResolved = await ensureInspectionNetwork(client, "third-name");
      assert.equal(otherResolved.created, true);
      assert.notEqual(otherResolved.network.id, other.id);

      // Simulated concurrent race: create answers name-in-use, then the re-list finds the labeled winner.
      raceName = "raced-net";
      const raced = await ensureInspectionNetwork(client, "raced-net");
      assert.equal(raced.created, false);
      assert.equal(raced.network.id, "net_raced_by_other");

      // A name held by an unlabeled network makes create fail with name-in-use; after retries it errors.
      conflictWithLabeled = true;
      const started = Date.now();
      await assert.rejects(
        () => ensureInspectionNetwork(client, "taken-by-foreign"),
        /already in use by a network not labeled PointSafe/,
      );
      assert.ok(Date.now() - started >= 600, "should re-list and retry before reporting a foreign owner");
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("removeInspectionNetworkIfEmpty only removes our empty labeled network", async () => {
    let fake!: Control;
    fake = await control();
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const { network } = await ensureInspectionNetwork(client, "ps-removable");
      assert.equal(await removeInspectionNetworkIfEmpty(client, network), true);
      assert.equal(await removeInspectionNetworkIfEmpty(client, network), false, "second remove is a no-op");

      // Labeled network with a machine still attached must not be removed.
      const busy = await client.network.create({
        name: "ps-busy",
        labels: { [POINTSAFE_LABEL_KEY]: "airgap" },
      });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "busy-boot" });
      const m = await client.machine.create(
        { name: "busy-vm", from: boot, devices: [client.machine.device.net({ name: "eth0", network: busy })] },
        { wait: true },
      );
      if (!("arrived" in m)) throw new Error("seed VM failed");
      assert.equal(await removeInspectionNetworkIfEmpty(client, busy), false);
      assert.ok(maps(fake).networks.has(busy.id), "busy network must stay");
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("isolates baseline and target on distinct per-clone networks and reads back real egress state", async () => {
    const fake = await control();
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const baseNet = await createPerCloneNetwork(client, "ps-iso", "baseline");
      const targetNet = await createPerCloneNetwork(client, "ps-iso", "target");
      assert.notEqual(baseNet.network.id, targetNet.network.id);
      assert.notEqual(baseNet.network.name, targetNet.network.name);
      assert.equal(baseNet.network.labels?.[POINTSAFE_LABEL_KEY], "airgap");
      assert.equal(targetNet.network.labels?.[POINTSAFE_LABEL_KEY], "airgap");

      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "egress-boot-1" });
      const openVm = await client.machine.create(
        {
          name: "open-vm",
          from: boot,
          devices: [client.machine.device.net({ name: "eth0", network: baseNet.network, egress: true })],
        },
        { wait: true },
      );
      if (!("arrived" in openVm)) throw new Error("open VM failed");
      assert.equal(verifyCloneEgressDisabled(openVm.arrived as OciMachine), false, "egress: true must report false");

      const boot2 = await client.image.oci("docker.io/library/alpine:3.21", { name: "egress-boot-2" });
      const airVm = await client.machine.create(
        {
          name: "air-vm",
          from: boot2,
          devices: [client.machine.device.net({ name: "eth0", network: targetNet.network, egress: false })],
        },
        { wait: true },
      );
      if (!("arrived" in airVm)) throw new Error("air VM failed");
      assert.equal(verifyCloneEgressDisabled(airVm.arrived as OciMachine), true, "egress: false must report true");
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("boots a separate trusted offline-disk inspector VM without booting the untrusted Point and cleans up all disks", async () => {
    const fake = await control();
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const { point } = await seedPoint(client, "seed-offline-point");
      const net = await createPerCloneNetwork(client, "ps-offline", "target");
      const machinesBefore = maps(fake).machines.size;
      const disksBefore = maps(fake).disks.size;

      const inspector = await bootTrustedOfflineInspector(client, point.id, net.network, {
        label: "target",
        inspectorImage: "docker.io/library/alpine:3.21",
      });
      assert.equal(inspector.offlineDisk, true);
      assert.equal(inspector.airGap.egressConfiguredFalse, true);
      assert.equal(inspector.copiedDiskIds.length, 2, "must track both target copy and inspector boot disk");
      assert.equal(inspector.machine.labels?.["pointsafe/mode"], "offline-disk");

      const inspectDev = inspector.machine.devices.find((d) => d.kind === "block" && d.name === "inspect-target");
      assert.ok(inspectDev && inspectDev.kind === "block");
      assert.equal(inspectDev.mountAt, OFFLINE_TARGET_MOUNT);
      assert.notEqual(inspectDev.disk, point.disks["boot"], "must attach a COPY, never the frozen source Point disk");

      const cleaned = await cleanupCloneWithSweep(client, inspector);
      assert.equal(cleaned.machineRemoved, true);
      assert.deepEqual(cleaned.disksLeft, []);
      assert.equal(await removeInspectionNetworkIfEmpty(client, net.network), true);
      assert.equal(maps(fake).machines.size, machinesBefore);
      assert.equal(maps(fake).disks.size, disksBefore);
    } finally {
      await client.close();
      await fake.close();
    }
  });
});
