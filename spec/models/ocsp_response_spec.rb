require 'rails_helper'

RSpec.describe OcspResponse do
  let(:ocsp_response) { described_class.new(service_request, response) }
  let(:certificate) { Certificate.new(x509_cert) }

  let(:certificate_error) do
    TokenService.open(
      certificate.send(:token_for_invalid_certificate, {})
    )['error']
  end

  let(:certificate_store) { CertificateStore.instance }

  let(:cert_collection) do
    create_certificate_set(
      root_count: 2,
      intermediate_count: 2,
      leaf_count: 2
    )
  end

  let(:root_certs) { certificates_in_collection(cert_collection, :type, :root) }
  let(:intermediate_certs) { certificates_in_collection(cert_collection, :type, :intermediate) }
  let(:leaf_certs) { certificates_in_collection(cert_collection, :type, :leaf) }
  let(:cert) { leaf_certs.first }

  let(:root_cert) { root_certs.first.x509_cert }
  let(:intermediate_cert) { intermediate_certs.first.x509_cert }
  let(:leaf_cert) { leaf_certs.first.x509_cert }
  let(:status) { :valid }
  let(:valid_ocsp) { true }

  let(:service_request) do
    service = OcspService.new(certificate)
    service.send(:build_request)
    service
  end

  let(:request_der) { service_request.request.to_der }

  let(:response) do
    OpenSSL::OCSP::Response.new(
      create_ocsp_response(request_der, cert_collection, status, valid_ocsp)
    )
  end

  let(:ca_file_path) { data_file_path('certs.pem') }

  let(:ca_file_content) do
    cert_collection.map { |info| info[:certificate] }.map(&:to_pem).join("\n\n")
  end

  let(:root_cert_key_ids) { root_certs.map(&:key_id) }
  before(:each) do
    allow(IO).to receive(:binread).with(ca_file_path).and_return(ca_file_content)
    allow(IdentityConfig.store).to receive(:trusted_ca_root_identifiers).and_return(
      root_cert_key_ids
    )
    certificate_store.clear_root_identifiers
    certificate_store.add_pem_file(ca_file_path)
  end

  context 'a leaf cert' do
    let(:x509_cert) { leaf_cert }

    describe 'to_pem' do
      let(:pem) { ocsp_response.to_pem.split(/\n/) }

      it 'has a preamble line' do
        expect(pem).to include('----- BEGIN OCSP -----')
      end

      it 'has a postamble line' do
        expect(pem).to include('----- END OCSP -----')
      end
    end

    describe 'to_text' do
      let(:text) { ocsp_response.to_text }

      it 'has the subject certificate serial number' do
        expect(text).to include("Serial: #{certificate.serial}")
      end
    end

    describe '#logging_filename' do
      it 'includes keys and serial number' do
        expect(ocsp_response.logging_filename).to eq 'OCSP:' + [
          certificate.key_id,
          certificate.signing_key_id,
          certificate.serial,
        ].join('::')
      end
    end

    describe '#logging_content' do
      it 'includes the plaintext and the PEM form' do
        expect(ocsp_response.logging_content).to eq [
          certificate.to_pem,
          ocsp_response.to_pem,
          ocsp_response.to_text,
        ].join("\n")
      end
    end

    describe 'a cert that is revoked via ocsp' do
      let(:status) { :revoked }
      let(:ca_file_path) { data_file_path('certs.pem') }

      let(:ca_file_content) do
        cert_collection.map { |info| info[:certificate] }.map(&:to_pem).join("\n\n")
      end

      let(:root_cert_key_ids) { root_certs.map(&:key_id) }
      before(:each) do
        allow(IO).to receive(:binread).with(ca_file_path).and_return(ca_file_content)
        allow(IdentityConfig.store).to receive(:trusted_ca_root_identifiers).and_return(
          root_cert_key_ids
        )
        certificate_store.clear_root_identifiers
        certificate_store.add_pem_file(ca_file_path)
      end

      it { expect(ocsp_response.revoked?).to be_truthy }

      describe 'but with a "malformed" ocsp request' do
        let(:valid_ocsp) { false }

        it { expect(ocsp_response.revoked?).to be_falsey }
      end
    end

    describe 'OCSP answers checked against the CRL database' do
      let(:leaf_info) { cert_collection.find { |info| info[:type] == :leaf } }
      let(:issuer_info) { cert_for_id(leaf_info[:signing_cert_id], cert_collection) }
      let(:response_cert_id) { leaf_info[:cert_id] }
      let(:response_status) { OpenSSL::OCSP::V_CERTSTATUS_GOOD }
      let(:this_update) { 1.hour.ago }
      let(:next_update) { 1.day.from_now }
      let(:revoked_in_crl) { true }

      let(:response) do
        basic_response = OpenSSL::OCSP::BasicResponse.new
        basic_response.add_status(
          response_cert_id, response_status, 0, 10.days.ago, this_update, next_update, nil
        )
        basic_response.sign(issuer_info[:certificate].x509_cert, issuer_info[:key], [])
        OpenSSL::OCSP::Response.create(OpenSSL::OCSP::RESPONSE_STATUS_SUCCESSFUL, basic_response)
      end

      before do
        next unless revoked_in_crl

        CertificateAuthority.find_by!(key: certificate.signing_key_id).
          certificate_revocations.create!(serial: certificate.serial.to_s)
      end

      describe 'and a current OCSP response that says good' do
        it 'uses the OCSP response' do
          expect(ocsp_response.revoked?).to eq false
        end
      end

      describe 'and an OCSP response whose nextUpdate has passed' do
        let(:this_update) { 10.days.ago }
        let(:next_update) { 3.days.ago }

        it 'uses the CRL database instead' do
          expect(ocsp_response.revoked?).to eq true
        end

        describe 'that says revoked' do
          let(:response_status) { OpenSSL::OCSP::V_CERTSTATUS_REVOKED }
          let(:revoked_in_crl) { false }

          it 'still treats the cert as revoked' do
            expect(ocsp_response.revoked?).to eq true
          end
        end
      end

      describe 'and an OCSP response whose thisUpdate is in the future' do
        let(:this_update) { 1.day.from_now }
        let(:next_update) { 2.days.from_now }

        it 'uses the CRL database instead' do
          expect(ocsp_response.revoked?).to eq true
        end
      end

      describe 'and an OCSP response about a different certificate' do
        let(:response_cert_id) do
          other_leaf = leaf_cert.dup
          other_leaf.serial = leaf_cert.serial + 100
          OpenSSL::OCSP::CertificateId.new(
            other_leaf, issuer_info[:certificate].x509_cert, OpenSSL::Digest.new('SHA1')
          )
        end

        it 'uses the CRL database instead' do
          expect(ocsp_response.revoked?).to eq true
        end
      end

      describe 'and an OCSP response that says revoked with a SHA-256 certificate ID' do
        let(:response_status) { OpenSSL::OCSP::V_CERTSTATUS_REVOKED }
        let(:revoked_in_crl) { false }
        let(:response_cert_id) do
          OpenSSL::OCSP::CertificateId.new(
            leaf_cert, issuer_info[:certificate].x509_cert, OpenSSL::Digest.new('SHA256')
          )
        end

        it 'still treats the cert as revoked' do
          expect(ocsp_response.revoked?).to eq true
        end
      end
    end

    describe 'with no server response' do
      let(:response) {}

      describe '#logging_content' do
        it { expect(ocsp_response.logging_content).to eq 'No Response' }
      end

      describe '#to_text' do
        it { expect(ocsp_response.to_text).to match(/Invalid Response/) }
      end
    end
  end
end
