package fr.portfolio.qpki.cert;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IssuedCertificateRepository extends JpaRepository<IssuedCertificate, Long> {
    List<IssuedCertificate> findAllByOrderByIdDesc();
    Optional<IssuedCertificate> findBySerialNumber(String serialNumber);
    List<IssuedCertificate> findByCaIdAndStatus(String caId, CertStatus status);
    List<IssuedCertificate> findByStatusAndNotAfterBetween(CertStatus status, Instant from, Instant to);
}
