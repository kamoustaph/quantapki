import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export type Family = 'CLASSIC' | 'PQC';

export interface CertificateAuthority {
  id: string;
  name: string;
  family: Family;
  algorithm: string;
  rootAlgorithm: string;
  rootSubject: string;
  issuingSubject: string;
  notAfter: string;
  publicKeyBytes: number;
  chainPem: string;
}

export interface IssuedCertificate {
  id: number;
  serialNumber: string;
  commonName: string;
  subjectDn: string;
  dnsNames?: string;
  profile: string;
  keyAlgorithm: string;
  caId: string;
  notBefore: string;
  notAfter: string;
  status: 'VALID' | 'REVOKED';
  revokedAt?: string;
  revocationReason?: string;
  requestedBy: string;
  keyGeneratedByServer: boolean;
  daysLeft: number;
  expired: boolean;
}

export interface IssueRequest {
  commonName: string;
  dnsNames: string[];
  profile: string;
  keyAlgorithm?: string;
  validityDays: number;
  csrPem?: string;
}

export interface IssueResponse {
  certificate: IssuedCertificate;
  certificatePem: string;
  chainPem: string;
  privateKeyPem?: string;
}

export interface Catalog {
  algorithms: { code: string; label: string; family: Family }[];
  profiles: { code: string; label: string }[];
  revocationReasons: string[];
}

export interface PkiStats {
  total: number;
  valid: number;
  revoked: number;
  expired: number;
  expiringSoon: number;
  postQuantum: number;
  byAlgorithm: Record<string, number>;
  expiryWarningDays: number;
}

export interface SignResult {
  caId: string;
  algorithm: string;
  signer: string;
  documentSha256: string;
  signatureBytes: number;
  p7sBytes: number;
  durationMs: number;
  p7sBase64: string;
}

export interface VerifyResult {
  valid: boolean;
  signatureValid: boolean;
  trustedChain: boolean;
  revoked: boolean;
  expired: boolean;
  signer?: string;
  algorithm?: string;
  caId?: string;
  details: string[];
}

export interface SignatureBench {
  algorithm: string;
  family: Family;
  publicKeyBytes: number;
  signatureBytes: number;
  keyGenMs: number;
  signMs: number;
  verifyMs: number;
}

export interface KemBench {
  algorithm: string;
  family: Family;
  publicKeyBytes: number;
  ciphertextBytes: number;
  sharedSecretBytes: number;
  encapsMs: number;
  decapsMs: number;
}

export interface HybridDemo {
  plaintext: string;
  recovered: string;
  success: boolean;
  x25519PublicKeyBytes: number;
  mlKemPublicKeyBytes: number;
  mlKemCiphertextBytes: number;
  x25519SharedSecret: string;
  mlKemSharedSecret: string;
  derivedAesKey: string;
  ciphertextBase64: string;
  steps: string[];
}

export interface ApiInfo {
  application: string;
  version: string;
  hostname: string;
  securityEnabled: boolean;
  javaVersion: string;
}

@Injectable({ providedIn: 'root' })
export class PkiService {
  private readonly http = inject(HttpClient);
  // URL absolue : c'est elle que le MsalInterceptor compare à sa "protectedResourceMap"
  private readonly api = `${window.location.origin}/api`;

  info(): Observable<ApiInfo> {
    return this.http.get<ApiInfo>(`${this.api}/public/info`);
  }
  cas(): Observable<CertificateAuthority[]> {
    return this.http.get<CertificateAuthority[]>(`${this.api}/public/cas`);
  }
  catalog(): Observable<Catalog> {
    return this.http.get<Catalog>(`${this.api}/public/catalog`);
  }
  stats(): Observable<PkiStats> {
    return this.http.get<PkiStats>(`${this.api}/stats`);
  }
  certificates(): Observable<IssuedCertificate[]> {
    return this.http.get<IssuedCertificate[]>(`${this.api}/certificates`);
  }
  issue(req: IssueRequest): Observable<IssueResponse> {
    return this.http.post<IssueResponse>(`${this.api}/certificates`, req);
  }
  revoke(id: number, reason: string): Observable<IssuedCertificate> {
    return this.http.post<IssuedCertificate>(`${this.api}/certificates/${id}/revoke`, { reason });
  }
  pem(id: number): Observable<string> {
    return this.http.get(`${this.api}/certificates/${id}/pem`, { responseType: 'text' });
  }
  ocsp(id: number): Observable<{ result: string; command: string }> {
    return this.http.get<{ result: string; command: string }>(`${this.api}/certificates/${id}/ocsp`);
  }
  sign(file: File, caId: string): Observable<SignResult> {
    const form = new FormData();
    form.append('file', file);
    form.append('caId', caId);
    return this.http.post<SignResult>(`${this.api}/sign`, form);
  }
  verify(file: File, signature: File): Observable<VerifyResult> {
    const form = new FormData();
    form.append('file', file);
    form.append('signature', signature);
    return this.http.post<VerifyResult>(`${this.api}/public/verify`, form);
  }
  benchmark(iterations: number): Observable<{ signatures: SignatureBench[]; kems: KemBench[] }> {
    return this.http.get<{ signatures: SignatureBench[]; kems: KemBench[] }>(`${this.api}/lab/benchmark`, {
      params: { iterations },
    });
  }
  hybrid(message: string): Observable<HybridDemo> {
    return this.http.post<HybridDemo>(`${this.api}/lab/hybrid`, { message });
  }
  me(): Observable<Record<string, unknown>> {
    return this.http.get<Record<string, unknown>>(`${this.api}/me`);
  }
}

/** Téléchargement d'un contenu généré côté navigateur. */
export function download(filename: string, content: string | Uint8Array, type = 'application/x-pem-file'): void {
  const blob = new Blob([content as BlobPart], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
