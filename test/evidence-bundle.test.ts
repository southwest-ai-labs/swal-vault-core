import { describe, expect, it } from "vitest";
import {
	createSealedPack,
	packMetadataForEntity,
	packWithoutShares,
} from "../src/sealedPack.js";
import {
	sealPrivateDocumentBundle,
	unsealPrivateDocumentBundle,
} from "../src/evidenceBundle.js";

describe("@swal/vault evidenceBundle", () => {
	it("seals and unseals a typed business document + attachment hashes with 2-of-3 Shamir shares", async () => {
		interface DemoLease {
			unitCode: string;
			monthlyRent: number;
			tenantName: string;
		}

		const sealed = await sealPrivateDocumentBundle<DemoLease>({
			appId: "nido",
			instanceId: "prop-10x25",
			entityType: "lease_contract",
			entityId: "lease-hab-01",
			document: {
				unitCode: "HAB-01",
				monthlyRent: 750_000,
				tenantName: "Tenant One",
			},
			attachments: [
				{
					id: "photo-1",
					sha256: "abc123def456",
					mimeType: "image/jpeg",
					storageKey: "r2://handover/photo-1.jpg",
					caption: "Kitchen faucet move-in",
					capturedAt: "2026-12-24T00:00:00.000Z",
				},
			],
		});

		expect(sealed.packId.length).toBeGreaterThan(0);
		expect(sealed.contentHash.length).toBeGreaterThan(0);

		const restored = await unsealPrivateDocumentBundle<DemoLease>(
			sealed.cloudSafePack,
			[sealed.deviceShare, sealed.recoveryShare],
		);

		expect(restored.schemaVersion).toBe("swal-evidence-bundle/1.0");
		expect(restored.document.unitCode).toBe("HAB-01");
		expect(restored.document.monthlyRent).toBe(750_000);
		expect(restored.attachments.length).toBe(1);
	});

	it("keeps the document out of the cloud pack and refuses one share or altered data", async () => {
		const sealed = await sealPrivateDocumentBundle({
			appId: "nido",
			instanceId: "p1",
			entityType: "lease_contract",
			entityId: "l1",
			document: { tenantName: "Tenant One" },
		});
		const { cloudSafePack, deviceShare, recoveryShare, cloudShare } = sealed;
		expect(JSON.stringify(cloudSafePack)).not.toContain("Tenant One");
		expect(cloudSafePack.shares).toHaveLength(0);

		await expect(
			unsealPrivateDocumentBundle(cloudSafePack, [deviceShare, deviceShare]),
		).rejects.toThrow();
		await expect(
			unsealPrivateDocumentBundle(
				{
					...cloudSafePack,
					metadata: { ...cloudSafePack.metadata, entityId: "l2" },
				},
				[recoveryShare, cloudShare],
			),
		).rejects.toThrow();
	});

	it("rejects a valid pack that is not an evidence bundle", async () => {
		const incomplete = '{"schemaVersion":"swal-evidence-bundle/1.0"}';
		for (const body of ['{"hello":1}', "null", incomplete]) {
			const pack = await createSealedPack(
				new TextEncoder().encode(body),
				packMetadataForEntity("note", "n1", "nido", "p1"),
			);
			await expect(
				unsealPrivateDocumentBundle(packWithoutShares(pack), [
					pack.shares[0],
					pack.shares[1],
				]),
			).rejects.toThrow("swal-evidence-bundle/1.0");
		}
	});
});
