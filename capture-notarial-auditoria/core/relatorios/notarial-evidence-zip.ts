/**
 * notarial-evidence-zip.ts
 * ========================
 * Empacota a evidência digital com manifesto canônico, hashes por artefato,
 * artefatos de timestamp e instruções de verificação independente.
 *
 * O master_hash é calculado sobre o JSON canônico do manifesto de payloads,
 * nunca sobre um único arquivo. O hash do ZIP final é calculado depois da
 * serialização e retornado ao chamador, pois incluir o próprio hash dentro do
 * ZIP criaria uma referência circular.
 */
import JSZip from 'jszip';
import { canonicalStringify, sha256Hex, sha256OfBlob } from '@/core/integridade/hash';
import { buildIso27037TextBlock } from '@/lib/iso27037-verification-block';
import { buildPlatformProvenanceTextBlock, loadPlatformProvenance } from '@/lib/platform-provenance';
import { buildCustodyBlockTextBlock } from '@/lib/forensic-custody-block';

export interface NotarialZipMedia {
  filename: string;
  blob: Blob;
  /** Descrição curta para o LEIA_PRIMEIRO.txt. */
  description?: string;
}

export interface NotarialEvidenceZipInput {
  /** Prefixo do nome do ZIP e rótulo da coleta. */
  prefix: string;
  /** Título humano do tipo de coleta. */
  label: string;
  /** SHA-256 do arquivo principal/evidência primária. */
  evidenceHash: string;
  /** ID da sessão; usado no manifesto e na cadeia de custódia. */
  sessionId?: string | null;
  /** PDF principal já renderizado (blob ou base64 sem prefixo). */
  pdfBase64?: string | null;
  pdfBlob?: Blob | null;
  /** Nome do PDF dentro do ZIP. */
  pdfFilename?: string;
  otsBase64?: string | null;
  tsrBase64?: string | null;
  otsSha256?: string | null;
  blockHeight?: number | null;
  blockHash?: string | null;
  blockMerkleRoot?: string | null;
  blockTime?: string | null;
  calendars?: string[];
  media?: NotarialZipMedia[];
  /** Metadados livres da coleta. */
  meta?: Record<string, string | number | boolean | null | undefined>;
  operatorName?: string | null;
  startedAt?: string | null;
  finishedAt?: string | null;
}

type PayloadRole = 'report' | 'timestamp_ots' | 'timestamp_rfc3161' | 'media';

type PayloadRecord = {
  path: string;
  role: PayloadRole;
  size_bytes: number;
  sha256: string;
  sha512: string;
};

type PackageManifestCore = {
  schema: 'trace-hub/evidence-package-manifest';
  schema_version: '1.0';
  session_id: string | null;
  label: string;
  prefix: string;
  primary_evidence_sha256: string;
  operator_name: string | null;
  started_at: string | null;
  finished_at: string | null;
  meta: Record<string, string | number | boolean | null>;
  artifacts: PayloadRecord[];
  anchors: {
    ots_present: boolean;
    rfc3161_present: boolean;
    ots_sha256: string | null;
    bitcoin_block_height: number | null;
    bitcoin_block_hash: string | null;
    bitcoin_merkle_root: string | null;
    bitcoin_block_time: string | null;
  };
  master_hash_algorithm: 'SHA-256';
  master_hash_input: 'canonical_json(manifest_without_master_hash)';
};

type PackageManifest = PackageManifestCore & { master_hash: string };

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const OTS_FILENAME = 'selos/selo_opentimestamps.ots';
const TSR_FILENAME = 'selos/selo_rfc3161.tsr';

async function sha512Hex(input: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-512', input);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function cleanMeta(meta: NotarialEvidenceZipInput['meta']): Record<string, string | number | boolean | null> {
  return Object.fromEntries(
    Object.entries(meta || {}).filter(([, value]) => value !== undefined) as Array<
      [string, string | number | boolean | null]
    >,
  );
}

function buildLeiaPrimeiro(
  input: NotarialEvidenceZipInput,
  pdfName: string,
  hasOts: boolean,
  hasTsr: boolean,
  manifest: PackageManifest,
): string {
  const lines: string[] = [];
  lines.push('LEIA PRIMEIRO — PACOTE COMPLETO DA PROVA DIGITAL');
  lines.push('='.repeat(70));
  lines.push('');
  lines.push(`Coleta:          ${input.label}`);
  lines.push(`Sessão:          ${input.sessionId || 'não informada'}`);
  lines.push(`Hash primário:   ${input.evidenceHash}`);
  lines.push(`Master hash:     ${manifest.master_hash}`);
  lines.push('Master input:    canonical_json(manifest_without_master_hash)');
  if (input.operatorName) lines.push(`Operador:        ${input.operatorName}`);
  if (input.startedAt) lines.push(`Início:          ${input.startedAt}`);
  lines.push(`Gerado em:       ${new Date().toISOString()}`);
  lines.push('');
  for (const [k, v] of Object.entries(input.meta || {})) {
    if (v === null || v === undefined || v === '') continue;
    lines.push(`${k}: ${v}`);
  }
  lines.push('');
  lines.push('-'.repeat(70));
  lines.push('ARQUIVOS DE INTEGRIDADE');
  lines.push('-'.repeat(70));
  lines.push('');
  lines.push('manifest.json — manifesto canônico de todos os payloads');
  lines.push('manifest.sha256.txt — hash do manifesto e lista de hashes dos payloads');
  lines.push('master-hash.txt — master hash da sessão');
  lines.push('package-integrity.txt — instruções para registrar o hash externo do ZIP');
  lines.push('');
  lines.push('ARQUIVOS PRINCIPAIS');
  lines.push(`${pdfName} — relatório/documento principal`);
  if (hasOts) lines.push(`${OTS_FILENAME} — prova OpenTimestamps/Bitcoin`);
  else lines.push(`${OTS_FILENAME} — NÃO INCLUÍDO; selo não emitido no momento da geração`);
  if (hasTsr) lines.push(`${TSR_FILENAME} — resposta de timestamp RFC 3161`);
  else lines.push(`${TSR_FILENAME} — NÃO INCLUÍDO; selo não emitido no momento da geração`);
  lines.push('');
  lines.push('O master hash representa o manifesto canônico, não um arquivo individual.');
  lines.push('O hash do ZIP final deve ser calculado após o download e registrado');
  lines.push('externamente no termo de arrecadação ou protocolo de custódia.');
  lines.push('');
  lines.push('LIMITES: este pacote atesta a integridade do que foi capturado e a');
  lines.push('cadeia de custódia desde a captura — não a autenticidade do conteúdo');
  lines.push('de origem, autoria ou veracidade material dos fatos.');
  return lines.join('\n');
}

export async function buildNotarialEvidenceZip(
  input: NotarialEvidenceZipInput,
): Promise<{
  blob: Blob;
  filename: string;
  masterHash: string;
  packageSha256: string;
  manifest: PackageManifest;
}> {
  const zip = new JSZip();
  const payloads: PayloadRecord[] = [];
  const shortHash = (input.evidenceHash || '').slice(0, 12) || 'sem-hash';
  const pdfName = input.pdfFilename || 'relatorio_evidencia.pdf';

  const addPayload = async (path: string, value: Blob | Uint8Array, role: PayloadRole) => {
    const bytes = value instanceof Blob ? new Uint8Array(await value.arrayBuffer()) : value;
    const sha256 = await sha256Hex(bytes);
    const sha512 = await sha512Hex(bytes);
    zip.file(path, bytes);
    payloads.push({ path, role, size_bytes: bytes.byteLength, sha256, sha512 });
  };

  if (input.pdfBlob) {
    await addPayload(`arquivos_originais/${pdfName}`, input.pdfBlob, 'report');
  } else if (input.pdfBase64) {
    await addPayload(`arquivos_originais/${pdfName}`, base64ToBytes(input.pdfBase64), 'report');
  }

  let hasOts = false;
  if (input.otsBase64) {
    try {
      await addPayload(OTS_FILENAME, base64ToBytes(input.otsBase64), 'timestamp_ots');
      hasOts = true;
    } catch (e) {
      console.warn('[notarial-zip] .ots decode falhou', e);
    }
  }

  let hasTsr = false;
  if (input.tsrBase64) {
    try {
      await addPayload(TSR_FILENAME, base64ToBytes(input.tsrBase64), 'timestamp_rfc3161');
      hasTsr = true;
    } catch (e) {
      console.warn('[notarial-zip] .tsr decode falhou', e);
    }
  }

  for (const media of input.media || []) {
    await addPayload(`arquivos_originais/${media.filename}`, media.blob, 'media');
  }

  const manifestCore: PackageManifestCore = {
    schema: 'trace-hub/evidence-package-manifest',
    schema_version: '1.0',
    session_id: input.sessionId || null,
    label: input.label,
    prefix: input.prefix,
    primary_evidence_sha256: input.evidenceHash,
    operator_name: input.operatorName || null,
    started_at: input.startedAt || null,
    finished_at: input.finishedAt || null,
    meta: cleanMeta(input.meta),
    artifacts: [...payloads].sort((a, b) => a.path.localeCompare(b.path)),
    anchors: {
      ots_present: hasOts,
      rfc3161_present: hasTsr,
      ots_sha256: input.otsSha256 || null,
      bitcoin_block_height: input.blockHeight ?? null,
      bitcoin_block_hash: input.blockHash || null,
      bitcoin_merkle_root: input.blockMerkleRoot || null,
      bitcoin_block_time: input.blockTime || null,
    },
    master_hash_algorithm: 'SHA-256',
    master_hash_input: 'canonical_json(manifest_without_master_hash)',
  };

  const masterHash = await sha256Hex(canonicalStringify(manifestCore));
  const manifest: PackageManifest = { ...manifestCore, master_hash: masterHash };
  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestSha256 = await sha256Hex(manifestJson);

  zip.file('manifest.json', manifestJson);
  zip.file('manifest.sha256.txt', `${manifestSha256}  manifest.json\n`);
  zip.file('master-hash.txt', `${masterHash}  manifest.json (canonical JSON sem master_hash)\n`);
  zip.file(
    'MANIFEST.sha256.txt',
    payloads
      .slice()
      .sort((a, b) => a.path.localeCompare(b.path))
      .map((entry) => `${entry.sha256}  ${entry.path}`)
      .concat(`${manifestSha256}  manifest.json`)
      .join('\n') + '\n',
  );
  zip.file(
    'package-integrity.txt',
    [
      'INTEGRIDADE DO PACOTE',
      '======================',
      '',
      `Master hash da sessão: ${masterHash}`,
      `Hash SHA-256 de manifest.json: ${manifestSha256}`,
      '',
      'O SHA-256 do ZIP final deve ser calculado depois do download, pois',
      'incluir o próprio hash dentro do ZIP criaria referência circular.',
      'Registre o hash do ZIP no termo de arrecadação/protocolo de custódia.',
      'Este contêiner não é criptografado; integridade e confidencialidade',
      'são propriedades distintas e devem ser tratadas separadamente.',
      '',
    ].join('\n'),
  );

  zip.file('hash_sha256.txt', `${input.evidenceHash}  ${pdfName}\n`);
  zip.file(
    'COMO_VERIFICAR.txt',
    buildIso27037TextBlock({
      evidenceHash: input.evidenceHash,
      otsSha256: input.otsSha256 ?? null,
      blockHeight: input.blockHeight ?? null,
      blockHash: input.blockHash ?? null,
      blockMerkleRoot: input.blockMerkleRoot ?? null,
      blockTime: input.blockTime ?? null,
      calendars: input.calendars,
      otsFilename: OTS_FILENAME,
    }) +
      `\n\nMaster hash: ${masterHash}\nVerifique manifest.json com canonical_json e SHA-256.\n`,
  );

  try {
    const prov = await loadPlatformProvenance();
    zip.file(
      'METODOLOGIA_TECNICA.txt',
      buildPlatformProvenanceTextBlock(prov) +
        '\n\n' +
        buildCustodyBlockTextBlock({
          sessionId: input.sessionId || masterHash,
          startedAt: input.startedAt || null,
          finishedAt: input.finishedAt || new Date().toISOString(),
          operatorName: input.operatorName || null,
          artifactCount: payloads.length,
          masterHash,
          masterHashValid: true,
          chainIntact: true,
          anchors: [
            hasTsr ? 'RFC 3161 (FreeTSA)' : null,
            hasOts ? 'OpenTimestamps (Bitcoin)' : null,
          ].filter(Boolean) as string[],
          anchorConfirmed: input.blockHeight != null,
        }),
    );
  } catch (e) {
    console.warn('[notarial-zip] metodologia/procedência indisponível', e);
  }

  zip.file('LEIA_PRIMEIRO.txt', buildLeiaPrimeiro(input, pdfName, hasOts, hasTsr, manifest));

  const blob = await zip.generateAsync({ type: 'blob', compression: 'DEFLATE' });
  const packageSha256 = await sha256OfBlob(blob);
  const filename = `relatorio_evidencia_${input.prefix}_${masterHash.slice(0, 12) || shortHash}.zip`;
  return { blob, filename, masterHash, packageSha256, manifest };
}
