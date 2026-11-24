# frozen_string_literal: true

require 'dotenv/load'
require 'active_support/core_ext/hash/except'
require 'active_support/core_ext/hash/indifferent_access'
require 'active_support/core_ext/object/blank'
require 'active_support/core_ext/object/to_query'
require 'base64'
require 'erubi'
require 'faraday'
require 'json'
require 'json/jwt'
require 'jwe'
require 'jwt'
require 'openssl'
require 'securerandom'
require 'sinatra/base'
require 'time'
require 'logger'
if ENV['NEW_RELIC_LICENSE_KEY'] && ENV['NEW_RELIC_APP_NAME']
  require 'newrelic_rpm'
  puts 'enabling newrelic'
end

require_relative './config'
require_relative './openid_configuration'
require_relative './attempts_configuration'
require_relative './third_party_login'
require_relative './lib/dpop'
require_relative './document_test_session'
require_relative './lib/america_gov/conversation_store'
require_relative './lib/america_gov/server_sealer'

module LoginGov::OidcSinatra
  JWT_CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
  ALLOWED_PLAINTEXT_KEYS = %w[
    application_url
    aws_region
    client_port
    client_user_agent
    email_already_registered
    failure_reason
    language
    mfa_device_type
    occurred_at
    otp_delivery_method
    rate_limit_type
    reauthentication
    reproof
    resend
    success
    unique_session_id
    user_agent
  ]

  class AppError < StandardError; end

  HANDOFF_LIFETIME_SECONDS = 600

  class ExchangeRefused < AppError
    attr_reader :error, :initiate_login_uri

    def initialize(body)
      refusal = JSON.parse(body.to_s)
      @error = refusal['error']
      @initiate_login_uri = refusal['initiate_login_uri']
      super(refusal['error_description'] || refusal['error'] || body.to_s)
    rescue JSON::ParserError
      super(body.to_s)
    end
  end

  class OpenidConnectRelyingParty < Sinatra::Base
    DOCUMENT_TEST_KINDS = %w[userinfo front back passport selfie].freeze
    set :erb, escape_html: true
    set :logger, proc { Logger.new(ENV['RACK_ENV'] == 'test' ? nil : $stdout) }

    if ENV['ENABLE_LOGGING'] == 'true'
        enable :logging, :dump_errors, :raise_errors, :show_exceptions
        settings.logger.info('enabling logging')
    end

    set :sessions, key: Config.new.session_cookie_key
    use Rack::Protection
    use Rack::Protection::AuthenticityToken

    configure :development do
      require 'byebug'
    end

    # rubocop:disable Metrics/BlockLength
    helpers ThirdPartyLogin

    helpers do
      def ial_select_options
        options = [
          ['1', 'Authentication only (default)'],
          ['2', 'Identity-verified'],
          ['0', 'IALMax'],
          ['step-up', 'Step-up Flow'],
          ['facial-match-preferred', 'Facial Match Preferred (ACR)'],
          ['facial-match-required', 'Facial Match Required (ACR)'],
        ]

        if config.eipp_allowed?
          options << [
            'enhanced-ipp-required', 'Enhanced In-Person Proofing (Enabled in dev & staging only)',
          ]
        end

        options
      end

      def scope_options
        # https://developers.login.gov/attributes/
        %w[
          sub
          email
          all_emails
          locale
          ial
          aal
          profile
          given_name
          family_name
          address
          phone
          birthdate
          social_security_number
          verified_at
          document_images
          x509
          x509_issuer
          x509_subject
          x509_presented
          site_key
        ]
      end

      def default_scopes_by_ial
        ial2_options = [
          '2',
          'facial-match-preferred',
          'facial-match-required',
          'enhanced-ipp-required',
        ]
        ial1_defaults = %w[openid email x509]
        ial1_defaults << 'site_key' if use_pkce?

        default_scopes_by_ial = {
          nil => ial1_defaults,
          '0' => %w[openid email social_security_number x509],
          '1' => ial1_defaults,
        }

        ial2_options.each do |ial2_option|
          default_scopes_by_ial[ial2_option] = %w[
            openid
            email
            profile
            social_security_number
            phone
            address
            x509
          ]
        end

        default_scopes_by_ial
      end

      def csrf_tag
        "<input type='hidden' name='authenticity_token' value='#{session[:csrf]}' />"
      end

      def attempts_events(ack: nil)
        auth = "Bearer #{client_id} #{config.attempts_shared_secret}"

        params = {
          maxEvents: 100,
          ack:,
        }

        connection = Faraday.new(
          url: config.attempts_url,
          params: params.compact,
          headers:{'Authorization' => auth },
        )

        response = connection.post
        if response.status != 200 && ENV['ENABLE_LOGGING'] == 'true'
          # rubocop:disable Layout/LineLength
          settings.logger.info("got !200 trying to query #{config.attempts_url} ")
          # rubocop:enable Layout/LineLength
        end
        raise AppError.new(response.body) if response.status != 200

        sets = JSON.parse(connection.post.body)['sets']

        sets.values.map do |jwe|
          jwe = JWE.decrypt(jwe, config.sp_private_key)
          if config.signed_events?
            jwe = JWT.decode(
              jwe,
              attempts_public_key,
              true,
              { algorithm: 'ES256' },
            ).first
          end

          jwe
        end
      end

      def event_data(event)
        return event.first if config.allow_all_events_plaintext

        redact_data(event.first, {})
      end

      def redact_data(event_data, hash)
        event_data.each_with_object(hash) do |(k, v), hash|
          if v.is_a?(Hash)
            hash[k] = redact_data(v, {})
          else
            if ALLOWED_PLAINTEXT_KEYS.include?(k)
              hash[k] = v
            else
              hash[k] = 'REDACTED'
            end
          end
        end
      end
    end
    # rubocop:enable Metrics/BlockLength

    def config
      @config ||= Config.new
    end

    def targets
      @targets ||= config.targets.map { |target| Target.from_config(target) }
    end

    def document_test_response(kind:, mode:, token_value:)
      request_headers = {}

      if mode == 'current'
        request_headers['Authorization'] = "Bearer #{token_value}"
      elsif mode == 'invalid'
        request_headers['Authorization'] = 'Bearer intentionally-invalid-test-token'
      end
      # Fixed paths on the configured IdP only; never follow claim URLs or redirects.
      connection = Faraday.new(url: config.idp_url, headers: request_headers) do |c|
        c.options.timeout = 15
        c.options.open_timeout = 5
        c.request :url_encoded
        c.adapter Faraday.default_adapter
      end
      return connection.get('/api/openid_connect/userinfo') if kind == 'userinfo'

      path = "/api/openid_connect/document_images/#{kind}"
      connection.post(path, document_image_request_body(URI.join(config.idp_url, path).to_s))
    end

    def document_test_report(response:, kind:)
      report = {
        status: response.status,
        content_type: response.headers['content-type'],
        cache_control: response.headers['cache-control'],
        pragma: response.headers['pragma'],
        nosniff: response.headers['x-content-type-options'],
        bytes: response.body.bytesize,
      }
      if response.status == 200
        report[:encrypted] = encrypted_response?(response)
        if kind == 'userinfo'
          data = JSON.parse(userinfo_claims_json(response))
          halt 502, 'IdP returned a non-object userinfo response.' unless data.is_a?(Hash)
          report[:claims] = %w[document_images document_metadata].to_h do |claim|
            value = data[claim]
            state =
              if !data.key?(claim)
                'absent'
              elsif value == {}
                'empty object'
              else
                'present'
              end
            [claim, { state: state, value: value }]
          end
        else
          # Only the image's media type and size go in the report.
          image = decrypted_document_image(response)
          report[:image] = { content_type: image[:content_type], bytes: image[:data].bytesize }
        end
      end
      report
    end

    get '/document-artifacts' do
      headers 'Cache-Control' => 'no-store'
      test_token_available = !DocumentTestSession.get(session[:document_test_id]).nil?
      erb :document_artifacts, locals: { test_token_available: test_token_available }
    end

    post '/document-artifacts/check' do
      headers 'Cache-Control' => 'no-store'
      token_value = DocumentTestSession.get(session[:document_test_id])
      halt 409, 'Test session expired or missing. Start a new test sign-in.' unless token_value

      kind = params[:kind]
      halt 400, 'Unknown check' unless DOCUMENT_TEST_KINDS.include?(kind)
      mode = params[:token_mode]
      halt 400, 'Unknown token mode' unless %w[current missing invalid].include?(mode)
      response = document_test_response(kind: kind, mode: mode, token_value: token_value)
      report = document_test_report(response: response, kind: kind)
      erb :document_test_result, locals: { report: report, kind: kind }
    rescue AppError => e
      halt 502, e.message
    rescue Faraday::Error, JSON::ParserError
      halt 502, 'IdP unavailable or returned invalid JSON. No successful result recorded.'
    end

    post '/document-artifacts/clear' do
      DocumentTestSession.delete(session.delete(:document_test_id))
      redirect '/document-artifacts'
    end

    get '/' do
      ial = prepare_step_up_flow(session:)
      erb :index, locals: home_locals(ial: ial, aal: params[:aal])
    rescue AppError => e
      render_error('Application', e)
    rescue Errno::ECONNREFUSED, Faraday::ConnectionFailed => e
      render_error('Connection', e)
    end

    get '/auth/request' do
      DocumentTestSession.delete(session.delete(:document_test_id))
      session[:document_test] = params[:document_test] == '1'
      clear_delegated_exchange
      session[:use_dpop] = params[:use_dpop] == 'true'
      simulate_csp_issue_if_selected(session: session, simulate_csp: params[:simulate_csp])
      prompt = params[:initiate_registration] ? 'create' : 'select_account'

      if params[:dpop_jkt].present?
        session[:dpop_bound] = true
        session[:dpop_jkt] = params[:dpop_jkt]
      else
        session.delete(:dpop_bound)
        session.delete(:dpop_jkt)
      end

      ial = prepare_step_up_flow(session:)
      auth_url = begin_login_gov_sign_in(
        ial:,
        aal: params[:aal],
        scopes: params[:requested_scopes] || [],
        prompt:,
        dpop_jkt: params[:dpop_jkt].presence,
      )

      settings.logger.info("Redirecting to #{auth_url}")

      redirect to(auth_url)
    rescue Errno::ECONNREFUSED, Faraday::ConnectionFailed => e
      render_error('Connection', e)
    end

    get '/delegated_exchange/request' do
      begin_delegated_exchange
    rescue Errno::ECONNREFUSED, Faraday::ConnectionFailed => e
      render_error('Connection', e)
    end

    get '/delegated_exchange/third_party_login' do
      begin_actor_third_party_login_from_form
    rescue Errno::ECONNREFUSED, Faraday::ConnectionFailed => e
      render_error('Connection', e)
    end

    # Third-party initiated login from a delegating application
    get '/initiate_login' do
      handoff = validate_third_party_initiation!(params)
      remember_target_third_party_handoff(**handoff)

      auth_url = begin_login_gov_sign_in(
        ial: config.third_party_sign_in_ial,
        aal: nil,
        scopes: default_scopes_by_ial[config.third_party_sign_in_ial] - ['openid'],
        prompt: 'select_account',
      )

      settings.logger.info(
        "third-party-initiated login from #{handoff[:target_link_uri]}; redirecting to Login.gov",
      )
      redirect to(auth_url)
    rescue ThirdPartyLogin::InvalidInitiation => e
      # Refused before anything was stored or redirected; the person stays where they are.
      halt 400, { 'Content-Type' => 'text/plain' }, "Cannot start sign-in: #{e.message}"
    rescue Errno::ECONNREFUSED, Faraday::ConnectionFailed => e
      render_error('Connection', e)
    end

    # rubocop:disable Metrics/BlockLength
    get '/auth/result' do
      code = params[:code]
      error = params[:error]

      if error.present?
        msg = (error == 'access_denied') ? 'You chose to exit before signing in' : error
        return sign_in_failed('Authentication', msg)
      end
      return sign_in_failed('Authentication', 'missing callback param: code') if code.nil?

      return sign_in_failed('Authentication', 'invalid state') if session[:state] != params[:state]

      if session[:dpop_bound]
        session[:pending_oidc_code] = code
        session.delete(:state)
        return redirect to('/')
      end

      token_response = token(code)
      access_token = token_response[:access_token]

      if actor_request?
        token_output = token_exchange(access_token, code)
        session.delete(:auth_request_query)
        session[:access_token] = token_output['access_token']
        session[:access_token_type] = token_output['token_type']
        return redirect to('/delegated_exchange')
      end

      id_token = token_response[:id_token]
      jwt = JWT.decode(id_token, idp_public_key, true, algorithm: 'RS256', leeway: 10).first

      return sign_in_failed('Authentication', 'invalid nonce') if jwt['nonce'] != session[:nonce]

      if session.delete(:document_test)
        session[:document_test_id] = DocumentTestSession.put(access_token)
        session.delete(:nonce)
        session.delete(:state)
        redirect '/document-artifacts'
      end

      userinfo_response = userinfo(access_token, token_type: token_response[:token_type])
      session.delete(:nonce)
      session.delete(:state)

      if session.delete(:step_up_enabled)
        aal = session.delete(:step_up_aal)

        redirect to("/auth/request?aal=#{aal}&ial=2")
      elsif session.delete(:simulate_csp)
        redirect to('https://www.example.com/')
      else
        session[:login_msg] = 'ok'
        session[:userinfo] = userinfo_response
        session[:email] = session[:userinfo][:email]
        stash_document_images(userinfo_response[:document_images], access_token)

        # The notice names the site that started this sign-in, so an ordinary sign-in in the same
        # browser clears whatever an earlier third-party-initiated one left behind.
        session.delete(:third_party_initiated_from)
        handoff = take_target_third_party_handoff
        if handoff
          # OpenID Connect Core 1.0 §4: the sign-in a third party started has completed, so the
          # person goes back to `target_link_uri`. The hand-off is consumed above, so a later
          # sign-in in this browser ends on this page as usual.
          session[:third_party_initiated_from] = URI.parse(handoff[:target_link_uri]).host
          redirect to(target_third_party_return_url(handoff, status: 'signed_in'))
        end

        redirect to('/')
      end
    rescue ExchangeRefused => e

      if session[:immediately_begin_third_party_login] == true
        # actor token exchange is refused bc the user has no identity
        # initiate third-party login
        resource = URI(session['token_resource'])
        target = targets.find { |target| URI(target.initiate_login_uri).origin == resource.origin }
        session.delete(:immediately_begin_third_party_login)

        return redirect_to_third_party_login(target.initiate_login_uri) if target.initiate_login_uri
      end

      sign_in_failed('Delegation', e.message)
    rescue AppError => e
      sign_in_failed('Application', e.message)
    end

    get '/third_party/return' do
      handoff = handle_third_party_handoff

      if handoff.nil? || handoff[:login_hint] != params[:login_hint]
        return render_error(
          'Delegation', 'The return from the agency does not match a sign-in this site started'
        )
      end

      if handoff[:started_at] < Time.now.to_i - HANDOFF_LIFETIME_SECONDS
        return render_error('Delegation', 'The sign-in at the agency took too long; start again')
      end

      unless params[:status] == 'signed_in'
        return render_error(
          'Delegation', "The sign-in at the agency (#{params[:iss]}) did not complete"
        )
      end

      session[:third_party_delegated_login_occurred] = true

      redirect to(actor_third_party_return_path(handoff))
    end

    post '/auth/dpop_token' do
      content_type :json
      payload = request_payload
      code = session.delete(:pending_oidc_code)
      dpop_proof = payload[:dpop_proof].to_s
      if code.blank?
        halt 400, { error: 'missing pending authorization code' }.to_json
      end
      halt 400, { error: 'missing DPoP proof' }.to_json if dpop_proof.blank?

      token_response = token(code, dpop_proof: dpop_proof)
      jwt = JWT.decode(
        token_response[:id_token],
        idp_public_key,
        true,
        algorithm: 'RS256',
        leeway: 10,
      ).first
      halt 401, { error: 'invalid nonce' }.to_json if jwt['nonce'] != session.delete(:nonce)

      session[:user_sub] = jwt['sub']
      session[:dpop_access_token] = token_response[:access_token]

      {
        access_token: token_response[:access_token],
        token_type: token_response[:token_type],
      }.to_json
    rescue AppError => e
      halt 502, { error: e.message }.to_json
    rescue StandardError => e
      settings.logger.error("DPoP token error: #{e.class}: #{e.message}")
      halt 500, { error: "#{e.class}: #{e.message}" }.to_json
    end

    post '/auth/dpop_userinfo' do
      content_type :json
      payload = request_payload
      access_token = session[:dpop_access_token]
      dpop_proof = payload[:dpop_proof].to_s
      halt 401, { error: 'missing access token' }.to_json if access_token.blank?
      halt 400, { error: 'missing DPoP proof' }.to_json if dpop_proof.blank?

      userinfo_response = userinfo(access_token, dpop_proof: dpop_proof)
      session[:login_msg] = 'ok'
      session[:email] = userinfo_response[:email]
      session[:user_sub] = userinfo_response[:sub]
      session[:site_key_public] = userinfo_response[:site_key_public]
      session[:userinfo] = userinfo_response.except(:site_key)

      userinfo_response.to_json
    rescue AppError => e
      halt 502, { error: e.message }.to_json
    rescue StandardError => e
      settings.logger.error("DPoP userinfo error: #{e.class}: #{e.message}")
      halt 500, { error: "#{e.class}: #{e.message}" }.to_json
    end

    get '/api/conversations' do
      require_authenticated_user!
      content_type :json
      user_sub = session[:user_sub]
      {
        user_sub: user_sub,
        items: conversation_store.list(user_sub),
        raw_store_json: conversation_store.raw_json_for(user_sub),
      }.to_json
    end

    post '/api/conversations' do
      require_authenticated_user!
      content_type :json
      payload = request_payload
      raw_record = (payload[:conversation] || {}).to_h
      epk = raw_record['epk'].is_a?(Hash) ? raw_record['epk'].slice('kty', 'crv', 'x', 'y') : nil
      record = raw_record.slice('kind', 'source', 'iv', 'aad', 'ciphertext').merge('epk' => epk)

      saved = conversation_store.append(user_sub: session[:user_sub], record: record)
      status 201
      {
        item: saved,
        raw_store_json: conversation_store.raw_json_for(session[:user_sub]),
      }.to_json
    end

    post '/api/conversations/server_sealed' do
      require_authenticated_user!
      content_type :json
      public_jwk = session[:site_key_public]
      if public_jwk.blank?
        halt 422, { error: 'No site_key_public in session yet' }.to_json
      end

      ticket = {
        kind: 'offline_case_summary',
        sender: 'America.gov Async Benefits Processor (Server-Sealed)',
        title: "Case Summary Ticket ##{rand(10_000..99_999)}",
        body: "Automated SSA eligibility & fraud-prevention summary sealed at " \
              "#{Time.now.utc.strftime('%H:%M:%S UTC')}. Encrypted using your public site key; " \
              "the server discarded the ephemeral key immediately.",
        timestamp: Time.now.utc.iso8601,
      }

      sealed = AmericaGov::ServerSealer.seal(
        ticket,
        public_jwk: public_jwk,
        user_sub: session[:user_sub],
      )
      saved = conversation_store.append(user_sub: session[:user_sub], record: sealed)

      status 201
      {
        item: saved,
        raw_store_json: conversation_store.raw_json_for(session[:user_sub]),
      }.to_json
    end

    delete '/api/conversations' do
      require_authenticated_user!
      content_type :json
      conversation_store.clear(session[:user_sub])
      { items: [], raw_store_json: '[]' }.to_json
    end

    get '/failure_to_proof' do
      render_error('Proofing', 'We were unable to verify your identity')
    end

    post '/handle-logout' do
      DocumentTestSession.delete(session.delete(:document_test_id))
      %i[
        userinfo
        email
        user_sub
        site_key_public
        dpop_bound
        dpop_jkt
        dpop_access_token
        pending_oidc_code
        third_party_initiated_from
        step_up_enabled
        step_up_aal
        irs
      ].each { |key| session.delete(key) }

      redirect to(logout_uri)
    end

    get '/logout' do
      session[:logout_msg] = 'ok'
      redirect to('/')
    end

    get '/api/health' do

      content_type :json
      {
        authorization_endpoint: openid_configuration.fetch('authorization_endpoint'),
        private_key_fingerprint: Digest::SHA1.hexdigest(config.sp_private_key.to_der),
        healthy: true,
      }.to_json
    rescue StandardError => e
      halt 500, {
        error: e.inspect,
        healthy: false,
      }.to_json

    end

    get '/attempts-api' do
      erb :attempts, locals: {
        attempts_events: attempts_events,
      }
    end

    post '/ack-events' do
      ack = params[:jtis].split(',')
      attempts_events(ack:)

      redirect to('attempts-api')
    end

    get '/target' do
      erb :target, locals: {
        token_type: session[:access_token_type],
        bound: session[:access_token_type] == 'DPoP',
        targets: targets,
        selected_target: selected_target&.issuer,
      }
    end

    get '/delegated_exchange/new' do
      clear_delegated_exchange
      redirect to('/delegated_exchange')
    end

    get '/delegated_exchange' do
      erb :delegated_exchange, locals: delegated_exchange_locals
    end

    post '/send-access-token' do
      target = targets.find { |target| target.issuer == params['target'] }
      return redirect to('/delegated_exchange') unless target && session[:access_token]

      token = session[:access_token]

      if session[:access_token_type] == 'DPoP'
        proof = Dpop.proof(key: dpop_key, method: 'GET', url: target.api, access_token: token)
        response = Faraday.get(
          "#{target.api}?#{{ access_token: session[:access_token] }.to_query}",
          nil,
          'Authorization' => "DPoP #{token}", 'DPoP' => proof,
        )

        session[:delegated_exchange_result] = {
          status: response.status,
          headers: response.headers.to_h,
          body: response.body,
          url: target.api,
        }

        content_type :json
        halt response.status, response.body
      end

      redirect to("#{target.api}?#{{ access_token: token }.to_query}")
    end

    get '/api/records' do
      content_type :json
      scheme, token = request.env['HTTP_AUTHORIZATION'].to_s.split(' ', 2)
      refuse_token('missing token') if token.nil?

      claims = decrypt_and_verify_delegated_token(token)
      jkt = claims.dig('cnf', 'jkt')

      if jkt
        unless scheme == 'DPoP'
          refuse_token('this token is bound to a key: present it with the DPoP scheme and a proof')
        end
        Dpop.verify_proof(
          proof: request.env['HTTP_DPOP'],
          method: request.request_method,
          url: request.url,
          access_token: token,
          expected_thumbprint: jkt,
        )
      elsif scheme != 'Bearer'
        refuse_token(
          'this token is not bound to a key: present it as a Bearer token', challenge: false
        )
      end

      { sub: claims['sub'], act: claims['act'], scope: claims['scope'], bound: !jkt.nil? }.to_json
    rescue Dpop::ProofError => e
      body = { error: 'invalid_dpop_proof', error_description: e.message }.to_json
      halt 401, dpop_challenge, body
    rescue JWT::DecodeError, JWE::DecodeError, OpenSSL::OpenSSLError => e
      halt 401, { error: 'invalid_token', error_description: e.message }.to_json
    end

    private

    def sign_in_failed(error_type, error)
      handoff = take_target_third_party_handoff

      if handoff.present? # it's a third-party initiated error if handoff is present
        settings.logger.info("third-party-initiated login failed: #{error_type}: #{error}")
        redirect to(target_third_party_return_url(handoff, status: 'failed'))
      end

      return render_error(error_type, error) if handoff.nil?
    end

    def begin_login_gov_sign_in(ial:, aal:, scopes:, prompt:, resource: nil, dpop_jkt: nil)
      session[:state] = random_value
      session[:nonce] = random_value
      session[:code_verifier] = random_value if use_pkce?
      session[:dpop_key] = Dpop.generate_key.to_pem if use_dpop?

      authorization_url(
        state: session[:state],
        nonce: session[:nonce],
        ial:,
        aal:,
        scopes:,
        code_verifier: session[:code_verifier],
        dpop_jkt: dpop_jkt || (Dpop.thumbprint(dpop_key) if use_dpop?),
        prompt:,
        resource:,
      )
    end

    def render_error(error_type, error=nil)
      session[:error] = error.to_s || 'Unknown error occurred'
      session[:error_type] = error_type

      redirect to('/')
    end

    def begin_delegated_exchange
      target = requested_target
      halt 400, 'No token exchange target selected' unless target

      clear_delegated_exchange
      session[:use_dpop] = params[:use_dpop] == 'true'
      session[:broker_request] = 'true'
      session[:immediately_begin_third_party_login] =
        params[:immediately_begin_third_party_login] == 'true'
      session[:token_resource] = target.resource
      session[:auth_request_query] = request.query_string
      auth_url = begin_login_gov_sign_in(
        ial: params[:ial],
        aal: params[:aal],
        scopes: ['email', 'token_exchange'],
        prompt: 'select_account',
        resource: target.resource,
      )

      settings.logger.info("Redirecting to #{auth_url}")

      redirect to(auth_url)
    end

    def begin_actor_third_party_login_from_form
      target = requested_target
      halt 400, 'No token exchange target selected' unless target
      halt 400, 'Target has no third-party login URI configured' unless target.initiate_login_uri

      session[:auth_request_query] = URI.encode_www_form(target: target.issuer)
      immediately_begin_delegation = params[:immediately_begin_delegation] == 'true'

      redirect_to_third_party_login(target.initiate_login_uri, immediately_begin_delegation:)
    end

    def delegated_exchange_locals
      {
        access_token: session[:access_token],
        result: session.delete(:delegated_exchange_result),
        selected_target: selected_target&.issuer,
        targets: targets,
        token_type: session[:access_token_type] || 'Bearer',
        bound: session[:access_token_type] == 'DPoP',
        third_party_delegated_login_occurred: session.delete(:third_party_delegated_login_occurred),
      }
    end

    def clear_delegated_exchange
      session.delete(:access_token)
      session.delete(:broker_request)
      session.delete(:delegated_exchange_result)
      session.delete(:token_resource)
      session.delete(:access_token_type)
      session.delete(:use_dpop)
      session.delete(:dpop_key)
    end

    def selected_target
      targets.find { |target| target.resource == session[:token_resource] }
    end

    def requested_target
      targets.find { |target| target.issuer == params[:target] }
    end

    def authorization_url(state:, nonce:, ial:, scopes:, aal:, code_verifier:, prompt:,
                          dpop_jkt: nil, resource: nil)
      endpoint = openid_configuration[:authorization_endpoint]
      request_params = {
        client_id: client_id,
        response_type: 'code',
        acr_values: acr_values(ial: ial, aal: aal),
        scope: scopes.join(' ') + ' openid',
        redirect_uri: File.join(config.redirect_uri, '/auth/result'),
        state: state,
        nonce: nonce,
        attempts_api_session_id: SecureRandom.uuid,
        prompt:,
        resource:,
        dpop_jkt: dpop_jkt,
      }

      if code_verifier
        request_params[:code_challenge] = url_safe_code_challenge(code_verifier)
        request_params[:code_challenge_method] = 'S256'
      end

      # RFC 9449 §10: binds the authorization code to the key.
      request_params[:dpop_jkt] = dpop_jkt if dpop_jkt

      "#{endpoint}?#{request_params.compact.to_query}"
    end

    def simulate_csp_issue_if_selected(session:, simulate_csp:)
      if simulate_csp
        session[:simulate_csp] = 'true'
      else
        session.delete(:simulate_csp)
      end
    end

    def prepare_step_up_flow(session:)
      ial = params[:ial]
      aal = params[:aal]
      if ial == 'step-up'
        ial = '1'
        session[:step_up_enabled] = 'true'
        session[:step_up_aal] = aal if /^\d$/.match?(aal)
      else
        session.delete(:step_up_enabled)
        session.delete(:step_up_aal)
      end

      ial
    end

    def acr_values(ial:, aal:)
      values = []

      values << (semantic_ial_values_enabled? ? semantic_ial_values[ial] : legacy_ial_values[ial])

      values << {
        '2' => 'http://idmanagement.gov/ns/assurance/aal/2',
        '2-phishing_resistant' => 'http://idmanagement.gov/ns/assurance/aal/2?phishing_resistant=true',
        '2-hspd12' => 'http://idmanagement.gov/ns/assurance/aal/2?hspd12=true',
      }[aal]

      values.compact.join(' ')
    end

    def legacy_ial_values
      {
        '0' => 'http://idmanagement.gov/ns/assurance/ial/0',
        '1' => 'http://idmanagement.gov/ns/assurance/ial/1',
        nil => 'http://idmanagement.gov/ns/assurance/ial/1',
        '2' => 'http://idmanagement.gov/ns/assurance/ial/2',
        'facial-match-preferred' => 'http://idmanagement.gov/ns/assurance/ial/2?bio=preferred',
        'facial-match-required' => 'http://idmanagement.gov/ns/assurance/ial/2?bio=required',
      }
    end

    def semantic_ial_values
      {
        '0' => 'http://idmanagement.gov/ns/assurance/ial/0',
        '1' => 'urn:acr.login.gov:auth-only',
        nil => 'urn:acr.login.gov:auth-only',
        '2' => 'urn:acr.login.gov:verified',
        'facial-match-required' => 'urn:acr.login.gov:verified-facial-match-required',
        'facial-match-preferred' => 'urn:acr.login.gov:verified-facial-match-preferred',
      }
    end

    def semantic_ial_values_enabled?
      ENV['semantic_ial_values_enabled'] == 'true'
    end

    def use_pkce?
      ENV.fetch('PKCE', 'true') == 'true' || session[:use_dpop] == true
    end

    def use_dpop?
      use_pkce? && session[:use_dpop] == true
    end

    def dpop_key
      Dpop.key_from_pem(session[:dpop_key])
    end

    def dpop_headers(access_token: nil)
      return {} unless use_dpop?

      proof = Dpop.proof(
        key: dpop_key, method: 'POST', url: openid_configuration[:token_endpoint], access_token:,
      )
      { 'DPoP' => proof }
    end

    def dpop_challenge
      { 'WWW-Authenticate' => %(DPoP algs="#{Dpop::ALLOWED_ALGORITHMS.join(' ')}") }
    end

    def refuse_token(description, challenge: true)
      body = { error: 'invalid_token', error_description: description }.to_json
      halt 401, (challenge ? dpop_challenge : {}), body
    end

    def decrypt_and_verify_delegated_token(token)
      jwt = JWE.decrypt(token, config.sp_private_key)
      JWT.decode(
        jwt,
        idp_public_key,
        true,
        algorithm: 'RS256',
        leeway: 10,
        verify_iss: true,
        iss: idp_domain,
        verify_aud: true,
        aud: client_id,
      ).first
    end

    # Login.gov names itself by host in `iss`; the sample knows it by URL.
    def idp_domain
      uri = URI.parse(config.idp_url)
      uri.port == uri.default_port ? uri.host : "#{uri.host}:#{uri.port}"
    end

    def openid_configuration
      if config.cache_oidc_config?
        OpenidConfiguration.cached
      else
        OpenidConfiguration.live
      end
    end

    def idp_public_key
      if config.cache_oidc_config?
        OpenidConfiguration.cached_idp_public_key(openid_configuration)
      else
        OpenidConfiguration.live_idp_public_key(openid_configuration)
      end
    end

    def attempts_config
      AttemptsConfiguration.cached
    end

    def attempts_public_key
      AttemptsConfiguration.cached_attempts_public_key(attempts_config)
    end

    def token(code, dpop_proof: nil)
      token_params = {
        grant_type: 'authorization_code',
        code: code,
      }

      if use_pkce?
        token_params[:code_verifier] = session[:code_verifier]
      else
        token_params[:client_assertion_type] = JWT_CLIENT_ASSERTION_TYPE
        token_params[:client_assertion] = client_assertion_jwt
      end

      request_headers = dpop_proof.present? ? { 'DPoP' => dpop_proof } : dpop_headers
      response = Faraday.post(
        openid_configuration[:token_endpoint],
        token_params,
        request_headers,
      )
      if response.status != 200 && ENV['ENABLE_LOGGING'] == 'true'
        # rubocop:disable Layout/LineLength
        settings.logger.info("got !200 trying to query #{openid_configuration[:token_endpoint]} with #{token_params}")
        # rubocop:enable Layout/LineLength
      end
      raise AppError.new(response.body) if response.status != 200
      json response.body
    end

    # private_key_jwt client assertion (RFC 7523) for the given audience
    def client_assertion_jwt(aud: openid_configuration[:token_endpoint])
      jwt_payload = {
        iss: client_id,
        sub: client_id,
        aud: aud,
        jti: random_value,
        exp: Time.now.to_i + 1000,
      }

      JWT.encode(jwt_payload, config.sp_private_key, 'RS256')
    end

    def userinfo(access_token, token_type: 'Bearer', dpop_proof: nil)
      url = openid_configuration[:userinfo_endpoint]

      headers = if dpop_proof.present?
                  { 'Authorization' => "DPoP #{access_token}", 'DPoP' => dpop_proof }
                else
                  userinfo_auth_headers(access_token:, token_type:, url:)
                end
      response = Faraday.new(url:, headers:).get('')
      raise AppError.new(response.body) if response.status != 200

      JSON.parse(userinfo_claims_json(response)).with_indifferent_access
    end

    def userinfo_claims_json(response)
      decrypt_response(response).first
    end

    def fetch_document_image(url, access_token:)
      connection = Faraday.new(url: url, headers: { 'Authorization' => "Bearer #{access_token}" })
      response = connection.post('', document_image_request_body(url))
      return decrypted_document_image(response) if response.status == 200

      { error: "#{response.status} #{response.body.to_s[0, 200]}" }
    rescue AppError => e
      { error: e.message }
    end

    def document_image_request_body(url)
      {
        client_assertion: client_assertion_jwt(aud: url),
        client_assertion_type: JWT_CLIENT_ASSERTION_TYPE,
      }
    end

    def decrypted_document_image(response)
      data, content_type = decrypt_response(response)
      { content_type: content_type.to_s.split(';').first, data: data }
    end

    # Plain body, or a compact JWE (RFC 7516) decrypted with the client's private key
    def decrypt_response(response)
      content_type = response.headers['Content-Type'].to_s
      return [response.body, content_type] unless encrypted_response?(response)

      header = JSON.parse(Base64.urlsafe_decode64(response.body.to_s.split('.').first.to_s))
      [JWE.decrypt(response.body, config.sp_private_key), header['cty'] || 'application/json']
    rescue JWE::DecodeError, OpenSSL::OpenSSLError, ArgumentError, JSON::ParserError => e
      raise AppError.new("Could not decrypt the encrypted response: #{e.message}")
    end

    def encrypted_response?(response)
      type = response.headers['Content-Type'].to_s
      type.start_with?('application/jwt', 'application/jose')
    end

    # Images are kept in the process-local store, never in the session cookie.
    def stash_document_images(image_urls, access_token)
      return unless image_urls.is_a?(Hash) && image_urls.present?

      images = image_urls.to_h { |type, url| [type.to_s, fetch_document_image(url, access_token:)] }
      session[:document_images_id] = DocumentTestSession.put(images)
    end

    def take_document_images
      session.delete(:broker_request)
      session.delete(:selected_target)
      DocumentTestSession.get(session.delete(:document_images_id)) || {}
    end

    def document_image_data_url(image)
      "data:#{image[:content_type]};base64,#{Base64.strict_encode64(image[:data])}"
    end

    def userinfo_auth_headers(access_token:, token_type:, url:)
      if token_type == 'DPoP'
        {
          'Authorization' => "DPoP #{access_token}",
          'DPoP' => Dpop.proof(key: dpop_key, method: 'GET', url:, access_token:),
        }
      else
        { 'Authorization' => "Bearer #{access_token}" }
      end
    end

    def token_exchange(subject_token, code)
      target = selected_target
      raise AppError.new('No token exchange target configured for this request') unless target

      token_params = {
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        client_id:,
        subject_token:,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        audience: target.issuer,
        resource: target.resource,
        requested_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      }

      response = Faraday.post(
        openid_configuration[:token_endpoint],
        token_params,
        dpop_headers(access_token: subject_token),
      )
      raise ExchangeRefused.new(response.body) if response.status != 200

      json response.body
    end

    def actor_request?
      session[:broker_request] == 'true'
    end

    def request_payload
      return @request_payload if defined?(@request_payload)

      body = request.body.read.to_s
      request.body.rewind if request.body.respond_to?(:rewind)
      parsed = body.empty? ? {} : JSON.parse(body)
      @request_payload = params.merge(parsed).with_indifferent_access
    rescue JSON::ParserError
      @request_payload = params.with_indifferent_access
    end

    def require_authenticated_user!
      return if session[:user_sub].present?

      content_type :json
      halt 401, { error: 'Unauthorized' }.to_json
    end

    def conversation_store
      @conversation_store ||= AmericaGov::ConversationStore.new
    end

    def home_locals(ial:, aal:)
      user_email = session[:email]
      user_sub = session[:user_sub]
      pending_dpop_code = session[:pending_oidc_code].present?
      error = session.delete(:error)
      {
        ial: ial,
        aal: aal,
        login_msg: session.delete(:login_msg),
        logout_msg: session.delete(:logout_msg),
        user_email: user_email,
        user_sub: user_sub,
        logout_uri: error.present? ? nil : logout_uri,
        userinfo: session.delete(:userinfo),
        document_images: take_document_images,
        error: error,
        error_type: session.delete(:error_type),
        third_party_initiated_from: user_email ? session[:third_party_initiated_from] : nil,
        pending_dpop_code: pending_dpop_code,
        america_gov_config: america_gov_config_for(
          pending_dpop_code: pending_dpop_code,
          user_sub: user_sub,
          user_email: user_email,
          error_present: error.present?,
        ),
      }
    end

    def america_gov_config_for(pending_dpop_code:, user_sub:, user_email:, error_present: false)
      oidc_config = error_present ? {} : openid_configuration
      {
        pendingDpop: pending_dpop_code,
        clientId: client_id,
        userSub: user_sub,
        userEmail: user_email,
        dpopJkt: session[:dpop_jkt],
        siteKeyPublic: session[:site_key_public],
        tokenEndpoint: oidc_config[:token_endpoint],
        userinfoEndpoint: oidc_config[:userinfo_endpoint],
      }
    end

    def client_id
      use_pkce? ? config.client_id_pkce : config.client_id
    end

    def logout_uri
      endpoint = openid_configuration[:end_session_endpoint]
      request_params = {
        client_id: client_id,
        post_logout_redirect_uri: File.join(config.redirect_uri, 'logout'),
        state: SecureRandom.hex,
      }.to_query

      "#{endpoint}?#{request_params}"
    end

    def json(response)
      JSON.parse(response.to_s).with_indifferent_access
    end

    def random_value
      SecureRandom.hex
    end

    def url_safe_code_challenge(code_verifier)
      Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false)
    end

    def maybe_redact_ssn(ssn)
      if config.redact_ssn?
        # redact all characters since they're all sensitive
        ssn = ssn&.gsub(/\d/, '#')
      end

      ssn
    end
  end
end
