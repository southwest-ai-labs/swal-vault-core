import {
	createSealedPack,
	packMetadataForEntity,
	packWithoutShares,
	unpackSealedPack,
} from "./sealedPack.js";

export interface EvidenceAttachmentRef {
	id: string;
	sha256: string;
	mimeType: string;
	storageKey: string;
	caption?: string;
	capturedAt: string;
}

export interface PrivateDocumentBundle<TDocument> {
	schemaVersion: "swal-evidence-bundle/1.0";
	appId: string;
	instanceId: string;
	entityType: string;
	entityId: string;
	createdAt: string;
	document: TDocument;
	attachments: EvidenceAttachmentRef[];
}

export interface SealBundleInput<TDocument> {
	appId: string;
	instanceId: string;
	entityType: string;
	entityId: string;
	document: TDocument;
	attachments?: EvidenceAttachmentRef[];
	createdAt?: string;
}

type SealedPackResult = Awaited<ReturnType<typeof createSealedPack>>;
type CloudSafePack = ReturnType<typeof packWithoutShares>;
type PackShare = SealedPackResult["shares"][number];

export interface SealedEvidenceBundleResult {
	packId: string;
	contentHash: string;
	cloudSafePack: CloudSafePack;
	deviceShare: PackShare;
	recoveryShare: PackShare;
	cloudShare: PackShare;
}

/**
 * Seals any structured business document + SHA-256 attachment manifest
 * (leases, 3D handover checklists, vehicle inspections, clinical notes)
 * using @swal/vault AES-256-GCM AEAD + Shamir 2-of-3 secret sharing.
 */
export async function sealPrivateDocumentBundle<TDocument>(
	input: SealBundleInput<TDocument>,
): Promise<SealedEvidenceBundleResult> {
	const bundle: PrivateDocumentBundle<TDocument> = {
		schemaVersion: "swal-evidence-bundle/1.0",
		appId: input.appId,
		instanceId: input.instanceId,
		entityType: input.entityType,
		entityId: input.entityId,
		createdAt: input.createdAt ?? new Date().toISOString(),
		document: input.document,
		attachments: input.attachments ?? [],
	};

	const payload = new TextEncoder().encode(JSON.stringify(bundle));
	const metadata = packMetadataForEntity(
		input.entityType,
		input.entityId,
		input.appId,
		input.instanceId,
	);
	const sealed = await createSealedPack(payload, metadata);
	const cloudSafePack = packWithoutShares(sealed);

	return {
		packId: sealed.id,
		contentHash: sealed.content_hash,
		cloudSafePack,
		deviceShare: sealed.shares[0],
		recoveryShare: sealed.shares[1],
		cloudShare: sealed.shares[2],
	};
}

function isBundleEnvelope(value: unknown): boolean {
	if (typeof value !== "object" || value === null) return false;
	const bundle = value as Record<string, unknown>;
	return (
		bundle.schemaVersion === "swal-evidence-bundle/1.0" &&
		["appId", "instanceId", "entityType", "entityId", "createdAt"].every(
			(key) => typeof bundle[key] === "string",
		) &&
		bundle.document !== undefined &&
		Array.isArray(bundle.attachments)
	);
}

/**
 * Unseals a cloud-safe evidence bundle using any 2 of the 3 Shamir shares
 * and verifies AEAD integrity before returning the typed document bundle.
 * `document` is typed by the caller and is not validated here. Decrypting proves
 * the bytes were not altered, not who wrote them: for authorship use
 * `verifySealedPackSignature` with pinned keys.
 */
export async function unsealPrivateDocumentBundle<TDocument>(
	cloudSafePack: CloudSafePack,
	shares: [PackShare, PackShare],
): Promise<PrivateDocumentBundle<TDocument>> {
	const decrypted = await unpackSealedPack(cloudSafePack, shares);
	const text = new TextDecoder().decode(decrypted);
	const bundle = JSON.parse(text) as PrivateDocumentBundle<TDocument>;
	if (!isBundleEnvelope(bundle)) {
		throw new Error("The sealed pack is not a swal-evidence-bundle/1.0.");
	}
	return bundle;
}
