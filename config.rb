# frozen_string_literal: true

require 'yaml'

CONFIG = {
  'locales' => [
    'fi_FI.UTF-8',
    'en_US.UTF-8',
    'sv_FI.UTF-8',
    'de_CH.UTF-8',
    'fr_CH.UTF-8'
  ],
  'puavo-rest' => {
    'server' => 'http://127.0.0.1',
    'organisation_domain' => 'www.example.net',
    'username' => 'test-user',
    'password' => 'secret'
  },
  'smtp' => {
    'from' => 'Opinsys <no-reply@opinsys.fi>',
    'via_options' => {
      'address' => 'localhost',
      'port' => 25,
      'enable_starttls_auto' => false
    }
  },
  'jwt' => 'secret',
  'session_secret' => 'foobar'
}

if ENV['RACK_ENV'] != 'test'
  begin
    CONFIG.merge!(YAML.load_file '/etc/puavo-accounts.yml')
  rescue StandardError => e
    raise "Cannot load /etc/puavo-accounts.yml: #{e}"
  end
end
