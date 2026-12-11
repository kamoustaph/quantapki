package fr.portfolio.qpki.crypto;

import java.io.StringReader;
import java.io.StringWriter;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/** Conversions PEM (le format texte "-----BEGIN ...-----"). */
public final class Pem {

    private Pem() { }

    public static String write(Object obj) {
        try (StringWriter sw = new StringWriter(); JcaPEMWriter w = new JcaPEMWriter(sw)) {
            w.writeObject(obj);
            w.flush();
            return sw.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Écriture PEM impossible", e);
        }
    }

    public static PKCS10CertificationRequest readCsr(String pem) {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object obj = parser.readObject();
            if (obj instanceof PKCS10CertificationRequest csr) {
                return csr;
            }
        } catch (Exception e) {
            throw new IllegalArgumentException("CSR illisible : " + e.getMessage(), e);
        }
        throw new IllegalArgumentException("Le texte fourni n'est pas une CSR PKCS#10 au format PEM");
    }
}
