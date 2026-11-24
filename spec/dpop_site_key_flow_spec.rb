# frozen_string_literal: true

require 'spec_helper'
require 'base64'
require 'digest'
require 'fileutils'
require 'json'
require 'openssl'
require 'securerandom'
require 'uri'

RSpec.describe LoginGov::OidcSinatra::OpenidConnectRelyingParty do
  let(:host) { 'http://localhost:3000' }
  let(:authorization_endpoint) { "#{host}/openid_connect/authorize" }
  let(:token_endpoint) { "#{host}/api/openid_connect/token" }
  let(:userinfo_endpoint) { "#{host}/api/openid_connect/userinfo" }
  let(:end_session_endpoint) { "#{host}/openid_connect/logout" }
  let(:jwks_endpoint) { "#{host}/api/openid_connect/certs" }
  let(:idp_private_key) { OpenSSL::PKey::RSA.new(read_fixture_file('idp.key')) }
  let(:tmp_store) do
    File.expand_path("../tmp/test_america_gov_conversations_#{SecureRandom.hex(4)}.json", __dir__)
  end

  let(:dpop_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:dpop_jwk) { JWT::JWK.new(dpop_key).export }
  let(:dpop_jkt) do
    canonical = {
      crv: dpop_jwk[:crv],
      kty: dpop_jwk[:kty],
      x: dpop_jwk[:x],
      y: dpop_jwk[:y],
    }.to_json
    Base64.urlsafe_encode64(Digest::SHA256.digest(canonical), padding: false)
  end

  before do
    ENV['PKCE'] = 'true'
    allow_any_instance_of(LoginGov::OidcSinatra::Config).
      to receive(:cache_oidc_config?).and_return(false)
    allow(AmericaGov::ConversationStore).to receive(:new).and_wrap_original do |orig, **kwargs|
      orig.call(path: kwargs.fetch(:path, tmp_store))
    end

    stub_request(:get, "#{host}/.well-known/openid-configuration").
      to_return(body: {
        authorization_endpoint: authorization_endpoint,
        token_endpoint: token_endpoint,
        userinfo_endpoint: userinfo_endpoint,
        end_session_endpoint: end_session_endpoint,
        jwks_uri: jwks_endpoint,
      }.to_json)

    idp_pub_jwk = JWT::JWK.new(OpenSSL::PKey::RSA.new(read_fixture_file('idp.key.pub'))).export
    stub_request(:get, jwks_endpoint).
      to_return(body: { keys: [{ alg: 'RS256', use: 'sig' }.merge(idp_pub_jwk)] }.to_json)
  end

  after do
    ENV['PKCE'] = 'false'
    FileUtils.rm_f(tmp_store)
  end

  def generate_id_token(nonce:, sub:)
    JWT.encode(
      { nonce: nonce, sub: sub },
      idp_private_key,
      'RS256',
      kid: JWT::JWK.new(idp_private_key).kid,
    )
  end

  def json_post(path, payload)
    post(
      path,
      payload.to_json,
      'CONTENT_TYPE' => 'application/json',
      'HTTP_X_CSRF_TOKEN' => last_request.session[:csrf],
      'rack.session' => last_request.session,
    )
  end

  it 'runs the DPoP authorization, token, userinfo, and server-sealed JSON store flow' do
    get '/auth/request', requested_scopes: %w[email site_key], dpop_jkt: dpop_jkt
    expect(last_response).to be_redirect

    query = Rack::Utils.parse_query(URI.parse(last_response.location).query)
    expect(query['dpop_jkt']).to eq(dpop_jkt)
    expect(query['code_challenge']).to match(/\A[A-Za-z0-9_-]{43}\z/)
    expect(query['scope']).to eq('email site_key openid')

    get '/auth/result',
        { code: 'code-123', state: query['state'] },
        'rack.session' => last_request.session
    expect(last_response).to be_redirect
    expect(URI.parse(last_response.location).path).to eq('/')

    get '/', {}, 'rack.session' => last_request.session
    expect(last_response).to be_ok
    expect(last_response.body).to include('"pendingDpop":true')

    token_stub = stub_request(:post, token_endpoint).
      with(headers: { 'DPoP' => 'proof-token' }).
      to_return(body: {
        access_token: 'dpop-access-token',
        token_type: 'DPoP',
        id_token: generate_id_token(nonce: query['nonce'], sub: 'user-sub-42'),
      }.to_json)

    json_post '/auth/dpop_token', dpop_proof: 'proof-token'
    expect(last_response).to be_ok
    expect(token_stub).to have_been_requested.once
    expect(JSON.parse(last_response.body)['access_token']).to eq('dpop-access-token')

    site_key = OpenSSL::PKey::EC.generate('prime256v1')
    site_pub_jwk = JWT::JWK.new(site_key).export.slice(:kty, :crv, :x, :y)

    userinfo_stub = stub_request(:get, userinfo_endpoint).
      with(headers: { 'Authorization' => 'DPoP dpop-access-token', 'DPoP' => 'proof-userinfo' }).
      to_return(body: {
        sub: 'user-sub-42',
        email: 'resident@america.gov',
        site_key: 'sealed.jwe.iv.ct.tag',
        site_key_public: site_pub_jwk,
      }.to_json)

    json_post '/auth/dpop_userinfo', dpop_proof: 'proof-userinfo'
    expect(last_response).to be_ok
    expect(userinfo_stub).to have_been_requested.once
    expect(JSON.parse(last_response.body)['site_key']).to eq('sealed.jwe.iv.ct.tag')
    expect(last_request.session[:userinfo]).not_to have_key('site_key')

    get '/', {}, 'rack.session' => last_request.session
    expect(last_response).to be_ok
    expect(last_response.body).to include('America.gov Mock Portal')

    json_post '/api/conversations',
              conversation: {
                kind: 'chat',
                source: 'browser',
                epk: site_pub_jwk,
                iv: 'iv123',
                aad: 'aad123',
                ciphertext: 'ciphertext-only-no-plaintext',
              }
    expect(last_response.status).to eq(201)

    json_post '/api/conversations/server_sealed', {}
    expect(last_response.status).to eq(201)

    get '/api/conversations', {}, 'rack.session' => last_request.session
    expect(last_response).to be_ok
    body = JSON.parse(last_response.body)
    expect(body['items'].length).to eq(2)
    expect(body['raw_store_json']).not_to include('SSA eligibility')

    sealed_item = body['items'].last
    epk = JWT::JWK.import(sealed_item['epk'].transform_keys(&:to_sym)).verify_key
    shared = site_key.dh_compute_key(epk.public_key)
    aes_key = OpenSSL::Digest::SHA256.digest(
      [1].pack('N') + shared + ['user-sub-42'.bytesize].pack('N') + 'user-sub-42' + 'A256GCM',
    )
    raw_ct = Base64.urlsafe_decode64(sealed_item['ciphertext'])
    cipher = OpenSSL::Cipher.new('aes-256-gcm').decrypt
    cipher.key = aes_key
    cipher.iv = Base64.urlsafe_decode64(sealed_item['iv'])
    cipher.auth_tag = raw_ct.byteslice(-16, 16)
    cipher.auth_data = sealed_item['aad']
    decrypted = JSON.parse(cipher.update(raw_ct.byteslice(0...-16)) + cipher.final)
    expect(decrypted['kind']).to eq('offline_case_summary')
    expect(decrypted['body']).to include('Automated SSA eligibility')

    delete '/api/conversations',
           {},
           'HTTP_X_CSRF_TOKEN' => last_request.session[:csrf],
           'rack.session' => last_request.session
    expect(last_response).to be_ok
    expect(JSON.parse(last_response.body)['items']).to eq([])
  end
end
