require 'rails_helper'
require 'rake'

RSpec.describe 'certs rake tasks' do
  before(:all) do
    Rails.application.load_tasks if Rake::Task.tasks.empty?
  end

  describe 'certs:print_expiring' do
    let(:task) { Rake::Task['certs:print_expiring'] }

    after { task.reenable }

    it 'checks the certs in the FICAM bundle' do
      bundle_subject = OpenSSL::X509::Certificate.load_file(
        Rails.root.join('config', 'cert_bundles', 'ficam_bundle.pem').to_s,
      ).min_by(&:not_after).subject.to_s

      expect { task.invoke('36500') }.
        to raise_error(SystemExit) { |error| expect(error.status).to eq(1) }.
        and output(include("Subject: #{bundle_subject}")).to_stdout
    end
  end
end
