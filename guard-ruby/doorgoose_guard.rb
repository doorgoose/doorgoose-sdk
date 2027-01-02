# frozen_string_literal: true

# Doorgoose Guard Middleware for Ruby / Rails (Apache-2.0)
#
# Sub-millisecond fail-open in-app RASP (SQLi, XSS, Path Traversal, AI Prompt Injection
# + non-reversible secret redaction), Ed25519 PolicyBundle verification + workspace protection
# rules (with automatic GET /api/v1/guard/bundle polling, ETag/If-None-Match, and public-key
# checks against the public key the owner configures, never one sent by the server), and
# non-blocking route telemetry Rack middleware (Ruby 3.0+ compatible).
#
# Modes:
#   - :monitor (default) — inspects requests & records RASP findings without blocking traffic
#   - :block             — actively blocks matched RASP attacks with HTTP 403 JSON
#   - :telemetry_only    — skips payload inspection and aggregates parameterized routes only
#
# Aggregates parameterized route templates & RASP security events in memory and flushes
# batches using one fork-safe background worker thread, a reused persistent HTTPS connection,
# 429/5xx Retry-After backoff with re-merge, a 3-failure circuit breaker, and an at_exit
# weak-reference flush hook.

require 'digest'
require 'json'
require 'net/http'
require 'stringio'
require 'timeout'
require 'uri'
require 'weakref'

unless defined?(DoorgooseGuardMiddleware)
  class DoorgooseGuardMiddleware
    DEFAULT_ENDPOINT          = 'https://app.doorgoose.com/api/v1/guard/ingest'
    FLUSH_INTERVAL_S          = 15.0
    DEFAULT_BUNDLE_INTERVAL_S = 60.0
    DEFAULT_BUNDLE_TIMEOUT_S  = 5.0
    DEFAULT_BUNDLE_JITTER_S   = 5.0
    MAX_ROUTES                = 100
    MAX_SECURITY_EVENTS       = 250
    MAX_BACKOFF_S             = 60.0
    CIRCUIT_BREAKER_THRESHOLD = 3
    MAX_RULE_PATTERN_LENGTH   = 128
    MAX_RULE_PATH_LENGTH      = 200
    MAX_RULE_WILDCARDS        = 4
    DEFAULT_MAX_INSPECT_BYTES = 16_384
    MAX_BODY_CONTENT_LENGTH   = 65_536
    MAX_BUNDLE_RESPONSE_BYTES = 4 * 1024 * 1024
    MAX_INGEST_RESPONSE_BYTES = 64 * 1024
    MAX_CHECKED_TEXT_BYTES    = 16_384
    FLUSH_CALL_TIMEOUT_S      = 5.0
    SDK_RUNTIME               = 'guard-ruby'

    class BodyLimitError < StandardError; end

    # Rack input that hands the app the bytes read for inspection first, then the rest of the body.
    class ReplayInput
      READ_PIECE_BYTES = 65_536

      def initialize(head, source)
        @head = head.b
        @source = source
        @io = nil
      end

      def read(length = nil, outbuf = nil)
        io.read(length, outbuf)
      end

      def gets(*args)
        io.gets(*args)
      end

      def each(&block)
        io.each(&block)
        self
      end

      def rewind
        io.rewind
      end

      private

      # The rest of the body is read in pieces, and only when the app asks for it.
      def io
        @io ||= begin
          body = @head.dup
          while (piece = @source.read(READ_PIECE_BYTES))
            body << piece.b
          end
          StringIO.new(body)
        end
      end
    end

    SQLI_RE             = /(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|'\s*or\s*'1'\s*=\s*'1)/i
    XSS_RE              = /(<\s*script\b[^<>]{0,256}>|(?:^|[\s"'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]{0,256}\bon(?:error|load|focus|toggle|mouseover)\s*=)/i
    PATH_TRAVERSAL_RE   = %r{(\.\.[/\\]|/etc/passwd|/etc/shadow|%2e%2e%2f)}i
    PROMPT_INJECTION_RE = /(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy|exfiltrate\s+secrets)/i
    AWS_KEY_RE          = /AKIA[0-9A-Z]{16}/
    STRIPE_KEY_RE       = /sk_(?:live|test)_[A-Za-z0-9]{16,}/
    UNSAFE_WILDCARD_RE  = /[(){}\[\]\\+?|^$]/

    ED25519_P = (1 << 255) - 19
    ED25519_L = (1 << 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493
    ED25519_D = (-121_665 * 121_666.pow(ED25519_P - 2, ED25519_P)) % ED25519_P
    ED25519_I = 2.pow((ED25519_P - 1) / 4, ED25519_P)

    @instances_mutex = Mutex.new
    @instances = []
    @at_exit_installed = false

    class << self
      def register_for_shutdown(instance)
        @instances_mutex.synchronize do
          @instances.reject! { |ref| !ref.weakref_alive? }
          @instances << WeakRef.new(instance)
          unless @at_exit_installed
            @at_exit_installed = true
            at_exit { shutdown_all }
          end
        end
      rescue StandardError
        nil
      end

      def shutdown_all
        refs = @instances_mutex.synchronize { @instances.dup }
        refs.each do |ref|
          next unless ref.weakref_alive?

          begin
            ref.__getobj__.shutdown(timeout: 1.5)
          rescue WeakRef::RefError, StandardError
            nil
          end
        end
      end

      def redact_secrets(text)
        out = text.to_s.gsub(AWS_KEY_RE, '[REDACTED_AWS_KEY]')
        out.gsub(STRIPE_KEY_RE, '[REDACTED_STRIPE_KEY]')
      end

      def normalize_unicode_prompt(text)
        text.to_s.each_codepoint.with_object(+'') do |cp, acc|
          next if (cp >= 0xE0000 && cp <= 0xE007F) || cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF

          acc << cp
        end
      end

      def lenient_percent_decode(raw)
        cur = raw.to_s.b.force_encoding(Encoding::UTF_8).scrub
        2.times do
          nxt = cur.tr('+', ' ').gsub(/(?:%\h\h)+/) { |run| decode_percent_run(run) }
          break if nxt == cur

          cur = nxt
        end
        cur
      rescue StandardError
        raw.to_s
      end

      # Collects the bytes of one run of %XX escapes and reads them as UTF-8.
      def decode_percent_run(run)
        bytes = run.scan(/%(\h\h)/).map { |pair| pair[0].to_i(16) }.pack('C*')
        bytes.force_encoding(Encoding::UTF_8).scrub
      end

      # The text the rules look at: at most MAX_CHECKED_TEXT_BYTES bytes, read as UTF-8.
      def checked_text(value)
        value.to_s.b.byteslice(0, MAX_CHECKED_TEXT_BYTES).force_encoding(Encoding::UTF_8).scrub
      end

      def decode_base64_strict(b64)
        clean = b64.to_s.strip
        return nil if clean.empty? || (clean.length % 4) != 0
        return nil unless clean.match?(%r{\A[A-Za-z0-9+/]+={0,2}\z})

        clean.unpack1('m0')
      rescue StandardError
        nil
      end

      def verify_policy_bundle_signature(payload, signature_b64, public_key_b64)
        msg = payload.is_a?(String) ? payload.b : payload.to_s.b
        sig = decode_base64_strict(signature_b64)
        pub = decode_base64_strict(public_key_b64)
        return false if sig.nil? || pub.nil?

        pub = pub[-32, 32] if pub.bytesize == 44
        return false unless sig.bytesize == 64 && pub.bytesize == 32

        r_bytes = sig.byteslice(0, 32)
        s_int = le_bytes_to_int(sig.byteslice(32, 32))
        return false if s_int >= ED25519_L

        r_pt = ed25519_decode_point(r_bytes)
        a_pt = ed25519_decode_point(pub)
        return false if r_pt.nil? || a_pt.nil?

        h = le_bytes_to_int(Digest::SHA512.digest(r_bytes + pub + msg)) % ED25519_L
        lhs = ed25519_scalar_mult(s_int, ed25519_base_point)
        rhs = ed25519_point_add(r_pt, ed25519_scalar_mult(h, a_pt))
        ed25519_point_equal?(lhs, rhs)
      rescue StandardError
        false
      end

      def safe_wildcard_value?(value, max_len)
        s = value.to_s
        return false if s.length > max_len || s.include?('**')

        wildcards = 0
        s.each_byte do |b|
          return false if b < 0x20 || b == 0x7F

          if b == 42 # '*'
            wildcards += 1
            return false if wildcards > MAX_RULE_WILDCARDS
          end
        end
        !UNSAFE_WILDCARD_RE.match?(s)
      end

      def match_safe_wildcard(pattern, input, anchored: false)
        pat = pattern.to_s.strip.downcase
        return true if pat.empty?

        max_len = anchored ? MAX_RULE_PATH_LENGTH : MAX_RULE_PATTERN_LENGTH
        return false unless safe_wildcard_value?(pat, max_len)

        text = input.to_s.downcase
        parts = pat.split('*', -1)
        if parts.length == 1
          return anchored ? (text == pat) : text.include?(pat)
        end

        pos = 0
        last = parts.length - 1
        parts.each_with_index do |part, i|
          next if part.empty?

          if anchored && i.zero?
            return false unless text.start_with?(part)

            pos = part.length
          elsif anchored && i == last
            return text.length >= pos + part.length && text.end_with?(part)
          else
            idx = text.index(part, pos)
            return false if idx.nil?

            pos = idx + part.length
          end
        end
        true
      end

      def match_route_glob(glob, path)
        clean_glob = glob.to_s.strip
        return false if clean_glob.empty?

        path_only = path.to_s.strip
        path_only = path_only.split(' ', 2)[1].to_s.strip if path_only.include?(' ')
        path_only = path_only.split('?', 2)[0].to_s if path_only.include?('?')
        match_safe_wildcard(clean_glob, path_only, anchored: true)
      end

      def bundle_url_from_endpoint(endpoint)
        clean = endpoint.to_s.strip.sub(%r{/+\z}, '')
        clean = DEFAULT_ENDPOINT if clean.empty?
        if clean.end_with?('/api/v1/guard/ingest')
          return "#{clean.delete_suffix('/api/v1/guard/ingest')}/api/v1/guard/bundle"
        end
        return clean if clean.end_with?('/api/v1/guard/bundle')

        "#{clean}/api/v1/guard/bundle"
      end

      private

      def le_bytes_to_int(bytes)
        acc = 0
        bytes.each_byte.with_index { |b, i| acc |= (b << (8 * i)) }
        acc
      end

      def ed25519_recover_x(y, sign)
        return nil if y >= ED25519_P

        y2 = (y * y) % ED25519_P
        u = (y2 - 1) % ED25519_P
        v = (ED25519_D * y2 + 1) % ED25519_P
        v3 = v.pow(3, ED25519_P)
        v7 = (v3 * v3 * v) % ED25519_P
        x = (u * v3 * ((u * v7) % ED25519_P).pow((ED25519_P - 5) / 8, ED25519_P)) % ED25519_P
        if (v * x * x) % ED25519_P != u
          x = (x * ED25519_I) % ED25519_P
          return nil if (v * x * x) % ED25519_P != u
        end
        return nil if x.zero? && sign == 1

        x = ED25519_P - x if (x & 1) != sign
        x
      end

      def ed25519_decode_point(raw)
        return nil unless raw.bytesize == 32

        val = le_bytes_to_int(raw)
        y = val & ((1 << 255) - 1)
        sign = (val >> 255) & 1
        x = ed25519_recover_x(y, sign)
        return nil if x.nil?

        [x, y, 1, (x * y) % ED25519_P]
      end

      def ed25519_point_add(p1, p2)
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = ((y1 - x1) * (y2 - x2)) % ED25519_P
        b = ((y1 + x1) * (y2 + x2)) % ED25519_P
        c = (2 * ED25519_D * t1 * t2) % ED25519_P
        d = (2 * z1 * z2) % ED25519_P
        e = (b - a) % ED25519_P
        f = (d - c) % ED25519_P
        g = (d + c) % ED25519_P
        h = (b + a) % ED25519_P
        [(e * f) % ED25519_P, (g * h) % ED25519_P, (f * g) % ED25519_P, (e * h) % ED25519_P]
      end

      def ed25519_scalar_mult(scalar, pt)
        res = [0, 1, 1, 0]
        cur = pt
        s = scalar
        while s > 0
          res = ed25519_point_add(res, cur) if (s & 1) == 1
          cur = ed25519_point_add(cur, cur)
          s >>= 1
        end
        res
      end

      def ed25519_point_equal?(p1, p2)
        ((p1[0] * p2[2] - p2[0] * p1[2]) % ED25519_P).zero? &&
          ((p1[1] * p2[2] - p2[1] * p1[2]) % ED25519_P).zero?
      end

      def ed25519_base_point
        @ed25519_base_point ||= begin
          by = (4 * 5.pow(ED25519_P - 2, ED25519_P)) % ED25519_P
          bx = ed25519_recover_x(by, 0) || 0
          [bx, by, 1, (bx * by) % ED25519_P]
        end
      end
    end

    attr_reader :mode

    def initialize(app, service:, api_key: ENV.fetch('DOORGOOSE_GUARD_KEY', ''),
                   public_key: ENV.fetch('DOORGOOSE_GUARD_PUBLIC_KEY', ''),
                   endpoint: DEFAULT_ENDPOINT, mode: :monitor,
                   flush_interval: FLUSH_INTERVAL_S,
                   bundle_refresh_interval: DEFAULT_BUNDLE_INTERVAL_S,
                   bundle_timeout: DEFAULT_BUNDLE_TIMEOUT_S,
                   bundle_jitter: DEFAULT_BUNDLE_JITTER_S,
                   max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                   max_routes: MAX_ROUTES, sender: nil, bundle_fetcher: nil,
                   workspace_id: '')
      @app                     = app
      @service                 = service.to_s
      @api_key                 = api_key.to_s.strip
      @configured_public_key   = public_key.to_s.strip
      @workspace_id            = workspace_id.to_s.strip
      @warned_missing_key      = false
      @uri                     = URI(endpoint)
      @bundle_uri              = URI(self.class.bundle_url_from_endpoint(endpoint))
      @mode                    = normalize_mode(mode)
      @flush_interval          = [flush_interval.to_f, 0.05].max
      @bundle_refresh_interval = bundle_refresh_interval.to_f
      @bundle_timeout          = [bundle_timeout.to_f, 0.05].max
      @bundle_jitter           = [bundle_jitter.to_f, 0.0].max
      @max_inspect_bytes       = [max_inspect_bytes.to_i, 512].max
      @max_routes              = [max_routes.to_i, 1].max
      @sender                  = sender
      @bundle_fetcher          = bundle_fetcher
      @mutex                   = Mutex.new
      @cv                      = ConditionVariable.new
      @route_counts            = Hash.new(0)
      @security_events         = []
      @virtual_patches         = []
      @has_bundle              = false
      @bundle_revision         = 0
      @bundle_etag             = +''
      @worker_pid              = nil
      @worker                  = nil
      @stopped                 = false
      @backoff_until           = 0.0
      @consecutive_failures    = 0
      self.class.register_for_shutdown(self)

      if should_poll_bundle?
        @mutex.synchronize { ensure_worker_locked! }
      end
    end

    def apply_policy_bundle(payload, signature_b64, public_key_b64)
      apply_verified_bundle(payload, signature_b64, public_key_b64, new_etag: '')
    end

    def refresh_bundle
      return false if @api_key.empty?
      if @configured_public_key.empty?
        warn_missing_public_key_once
        return false
      end

      etag = @mutex.synchronize { @bundle_etag.dup }
      headers = { 'X-Doorgoose-Guard-Key' => @api_key }
      headers['If-None-Match'] = etag unless etag.empty?

      status, resp_headers, raw_body = Timeout.timeout(@bundle_timeout) do
        if @bundle_fetcher
          @bundle_fetcher.call(@bundle_uri.to_s, headers, @bundle_timeout)
        else
          fetch_bundle_http(headers)
        end
      end

      return true if status == 304
      return false unless status == 200
      return false if raw_body.to_s.bytesize > MAX_BUNDLE_RESPONSE_BYTES

      feed = JSON.parse(raw_body)
      return false unless feed.is_a?(Hash)

      payload_bytes = self.class.decode_base64_strict(feed['payload'])
      sig_b64 = feed['signature'].to_s.strip
      return false if payload_bytes.nil? || payload_bytes.empty? || sig_b64.empty?

      lower_hdrs = {}
      (resp_headers || {}).each { |k, v| lower_hdrs[k.to_s.downcase] = v.to_s.strip }
      new_etag = lower_hdrs['etag'].to_s

      # The key comes only from the owner's settings. The response never supplies one.
      apply_verified_bundle(payload_bytes, sig_b64, @configured_public_key, new_etag: new_etag)
    rescue StandardError
      false
    end

    def evaluate_virtual_patch(route, method: '', path: '', query: '', headers: '', body: '', only_body_rules: false)
      rules = @mutex.synchronize { @virtual_patches.dup }
      return nil if rules.empty?

      start_ns = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      raw_route = route.to_s.strip
      if raw_route.include?(' ')
        parsed_method, parsed_path = raw_route.split(' ', 2)
      else
        parsed_method = ''
        parsed_path = raw_route
      end
      parsed_query = ''
      if parsed_path.include?('?')
        parsed_path, parsed_query = parsed_path.split('?', 2)
      end

      route_method = method.to_s.strip
      route_method = parsed_method.to_s.strip if route_method.empty?
      route_path = path.to_s.strip
      route_path = parsed_path.to_s.strip if route_path.empty?
      if route_path.include?('?')
        route_path, q_from_path = route_path.split('?', 2)
        query = q_from_path if query.to_s.empty?
      end
      effective_query = self.class.checked_text(query.to_s.empty? ? parsed_query.to_s : query.to_s)
      headers_text = self.class.checked_text(
        headers.is_a?(Hash) ? headers.map { |k, v| "#{k}: #{v}" }.join("\n") : headers.to_s
      )
      body_text = self.class.checked_text(body)

      rules.each do |rule|
        next if rule[:route_glob].empty?
        next if !rule[:service].empty? && rule[:service] != '*' && rule[:service] != @service

        rule_method = rule[:method]
        if !rule_method.empty? && rule_method != '*' &&
           (route_method.empty? || rule_method.casecmp?(route_method) == false)
          next
        end

        rule_pattern = rule[:pattern]
        target = rule[:target]
        next if only_body_rules && (rule_pattern.empty? || target != 'body')
        next unless self.class.match_route_glob(rule[:route_glob], route_path)

        unless rule_pattern.empty?
          next unless self.class.safe_wildcard_value?(rule_pattern, MAX_RULE_PATTERN_LENGTH)

          surface =
            case target
            when 'path'
              path_text = self.class.checked_text(route_path)
              "#{path_text}\n#{self.class.lenient_percent_decode(path_text)}"
            when 'query'
              effective_query.empty? ? '' : "#{effective_query}\n#{self.class.lenient_percent_decode(effective_query)}"
            when 'header'
              headers_text
            when 'body'
              body_text.empty? ? '' : "#{body_text}\n#{self.class.lenient_percent_decode(body_text)}"
            else
              ''
            end
          next if surface.empty? || !self.class.match_safe_wildcard(rule_pattern, surface, anchored: false)
        end

        lat_us = [((Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - start_ns) / 1000), 1].max
        blocking = (rule[:mode] == 'block')
        record_security_event(
          category: 'vpatch',
          route: route.to_s,
          blocked: blocking,
          latency_us: lat_us,
          snippet: "vpatch #{rule[:patch_id]}",
          rule_id: rule[:patch_id],
          finding_id: rule[:linked_finding_id]
        )
        next unless blocking

        return {
          allowed: false,
          action: 'block',
          category: 'vpatch',
          rule_id: rule[:patch_id],
          response_status: rule[:response_status],
          eval_latency_us: lat_us
        }
      end
      nil
    end

    def inspect_request(method, route, payload, query: nil, headers: '', body: '', only_body_rules: false)
      start_ns = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      clean_method = method.to_s.strip.upcase
      clean_route = route.to_s
      full_route = clean_method.empty? ? clean_route : "#{clean_method} #{clean_route}"

      vp = evaluate_virtual_patch(
        full_route,
        method: clean_method,
        path: clean_route.split('?', 2)[0].to_s,
        query: query.nil? ? clean_route.split('?', 2)[1].to_s : query.to_s,
        headers: headers,
        body: body,
        only_body_rules: only_body_rules
      )
      return vp unless vp.nil?

      raw = self.class.checked_text(payload)
      decoded = self.class.lenient_percent_decode(raw)
      combined = "#{raw} #{decoded}"

      category =
        if SQLI_RE.match?(combined)
          'sqli'
        elsif XSS_RE.match?(combined)
          'xss'
        elsif PATH_TRAVERSAL_RE.match?(combined)
          'path_traversal'
        end

      lat_us = [((Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - start_ns) / 1000), 1].max
      return { allowed: true, action: 'allow', category: '', eval_latency_us: lat_us } unless category

      blocking = (@mode == :block)
      record_security_event(
        category: category,
        route: full_route,
        blocked: blocking,
        latency_us: lat_us,
        snippet: "#{category} pattern matched"
      )
      {
        allowed: !blocking,
        action: blocking ? 'block' : 'monitor',
        category: category,
        response_status: 403,
        eval_latency_us: lat_us
      }
    rescue StandardError
      { allowed: true, action: 'allow', category: '', eval_latency_us: 1 }
    end

    def inspect_prompt(prompt, route: 'llm.prompt')
      start_ns = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      normalized = self.class.normalize_unicode_prompt(prompt)
      redacted = self.class.redact_secrets(normalized)
      injected = PROMPT_INJECTION_RE.match?(normalized)
      lat_us = [((Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - start_ns) / 1000), 1].max

      unless injected
        cat = redacted == normalized ? '' : 'ai_pii'
        return {
          allowed: true,
          action: cat.empty? ? 'allow' : 'redact',
          category: cat,
          redacted_text: redacted,
          eval_latency_us: lat_us
        }
      end

      blocking = (@mode == :block)
      record_security_event(
        category: 'ai_injection',
        route: route.to_s,
        blocked: blocking,
        latency_us: lat_us,
        snippet: redacted[0, 160].to_s
      )
      {
        allowed: !blocking,
        action: blocking ? 'block' : 'monitor',
        category: 'ai_injection',
        redacted_text: redacted,
        eval_latency_us: lat_us
      }
    rescue StandardError
      { allowed: true, action: 'allow', category: '', redacted_text: prompt.to_s, eval_latency_us: 1 }
    end

    def call(env)
      if @mode != :telemetry_only
        begin
          method = env['REQUEST_METHOD'].to_s.strip.upcase
          raw_path = env['PATH_INFO'].to_s
          qs = env['QUERY_STRING'].to_s
          target = qs.empty? ? raw_path : "#{raw_path}?#{qs}"
          headers_text, content_type, content_len = extract_rack_headers(env)
          dec = nil
          if !target.empty? || !headers_text.empty?
            dec = inspect_request(method, raw_path, target, query: qs, headers: headers_text)
          end

          if (dec.nil? || dec[:allowed]) && %w[POST PUT PATCH].include?(method) &&
             inspectable_body_content_type?(content_type) && content_len <= MAX_BODY_CONTENT_LENGTH
            rack_in = env['rack.input']
            if rack_in.respond_to?(:read)
              peeked = rack_in.read(@max_inspect_bytes).to_s
              unless peeked.empty?
                env['rack.input'] = ReplayInput.new(peeked, rack_in)
                dec = inspect_request(
                  method,
                  raw_path,
                  peeked,
                  query: qs,
                  headers: headers_text,
                  body: peeked,
                  only_body_rules: true
                )
              end
            end
          end

          if dec && !dec[:allowed]
            record_route(route_template(env))
            status = dec[:response_status].to_i
            status = 403 unless (400..599).cover?(status)
            body = JSON.generate({
              error: 'blocked_by_doorgoose_guard',
              category: dec[:category],
              ruleId: dec[:rule_id].to_s,
              service: @service
            })
            return [status, { 'Content-Type' => 'application/json' }, [body]]
          end
        rescue StandardError
          # Strict fail-open invariant: RASP errors never disrupt customer traffic.
          nil
        end
      end

      status, headers, body = @app.call(env)
      begin
        record_route(route_template(env))
      rescue StandardError
        # Strict fail-open invariant: telemetry errors (including ThreadError) never affect customer traffic.
        nil
      end
      [status, headers, body]
    end

    def shutdown(timeout: 2.0)
      worker = nil
      @mutex.synchronize do
        @stopped = true
        worker = @worker
        @cv.broadcast
      end
      worker&.join(timeout)
      remaining_counts, remaining_events = drain_pending
      if !remaining_counts.empty? || !remaining_events.empty?
        flush_batch(nil, remaining_counts, remaining_events, requeue_on_failure: false)
      end
      nil
    rescue StandardError
      nil
    end

    private

    def should_poll_bundle?
      return false if @api_key.empty? || @bundle_refresh_interval <= 0
      return false if @sender && @bundle_fetcher.nil? && @uri.to_s.sub(%r{/+\z}, '') == DEFAULT_ENDPOINT

      true
    end

    def apply_verified_bundle(payload, signature_b64, public_key_b64, new_etag:)
      return false unless self.class.verify_policy_bundle_signature(payload, signature_b64, public_key_b64)

      raw_text = payload.is_a?(String) ? payload.dup.force_encoding(Encoding::UTF_8) : payload.to_s
      doc = JSON.parse(raw_text)
      return false unless doc.is_a?(Hash)
      return false if !@workspace_id.empty? && doc['workspaceId'].to_s != @workspace_id

      ai_cfg = doc['aiMcpGuardrails']
      return false if ai_cfg.is_a?(Hash) && ai_cfg['reversibleTokenization'] == true

      revision = doc['revision'].to_i
      return false if revision < 0

      rules = []
      Array(doc['virtualPatches']).each do |item|
        next unless item.is_a?(Hash)

        raw_glob = item['routeGlob']
        next unless raw_glob.is_a?(String) && !raw_glob.strip.empty?

        patch_id = item['patchId'].is_a?(String) && !item['patchId'].empty? ? item['patchId'] : 'dg_guard_vpatch'
        status = item['responseStatus'].to_i
        status = 403 unless (400..599).cover?(status)
        rules << {
          patch_id: patch_id,
          cve: item['cve'].to_s,
          linked_finding_id: item['linkedFindingId'].to_s,
          service: item['service'].is_a?(String) ? item['service'] : '',
          method: item['method'].is_a?(String) ? item['method'].strip : '',
          mode: item['mode'].is_a?(String) ? item['mode'].strip.downcase : '',
          route_glob: raw_glob.strip,
          target: item['target'].nil? ? 'path' : (item['target'].is_a?(String) ? item['target'].strip.downcase : ''),
          pattern: item['pattern'].is_a?(String) ? item['pattern'].strip : '',
          response_status: status
        }
      end

      @mutex.synchronize do
        return false if @has_bundle && revision < @bundle_revision

        @virtual_patches = rules
        @has_bundle = true
        @bundle_revision = revision
        @bundle_etag = new_etag.to_s unless new_etag.to_s.empty?
      end
      true
    rescue StandardError
      false
    end

    def extract_rack_headers(env)
      lines = []
      env.each do |k, v|
        ks = k.to_s
        if ks.start_with?('HTTP_')
          lines << "#{ks[5..].tr('_', '-').downcase}: #{v}"
        elsif ks == 'CONTENT_TYPE' && !v.to_s.empty?
          lines << "content-type: #{v}"
        elsif ks == 'CONTENT_LENGTH' && !v.to_s.empty?
          lines << "content-length: #{v}"
        end
      end
      [lines.join("\n"), env['CONTENT_TYPE'].to_s, env['CONTENT_LENGTH'].to_i]
    end

    def inspectable_body_content_type?(ct)
      lower = ct.to_s.downcase
      lower.include?('application/json') ||
        lower.include?('application/x-www-form-urlencoded') ||
        lower.include?('text/plain')
    end

    def normalize_mode(val)
      case val.to_s.downcase.strip
      when 'block'
        :block
      when 'telemetry_only', 'telemetry'
        :telemetry_only
      else
        :monitor
      end
    end

    # Never transmit raw PATH_INFO or QUERY_STRING (may contain tokens or user IDs).
    # Supports Rails 7.1+ route_uri_pattern, Rails 5/6/7.0 path_parameters (controller#action),
    # Sinatra sinatra.route, and Rack SCRIPT_NAME. Unmatched requests map to _unmatched so
    # 404 scanner noise never inflates the root route.
    def route_template(env)
      method = env['REQUEST_METHOD'].to_s.upcase
      prefix = method.empty? ? '' : "#{method} "

      uri_pattern = env['action_dispatch.route_uri_pattern']
      if uri_pattern && !uri_pattern.to_s.empty?
        clean = uri_pattern.to_s.split('(').first.to_s
        return "#{prefix}#{clean}"
      end

      path_params = env['action_dispatch.request.path_parameters']
      if path_params.is_a?(Hash)
        ctrl = path_params[:controller] || path_params['controller']
        act  = path_params[:action] || path_params['action']
        if ctrl && act && !ctrl.to_s.empty? && !act.to_s.empty?
          return "#{prefix}rails:#{ctrl}##{act}"
        end
      end

      sinatra_route = env['sinatra.route']
      if sinatra_route && !sinatra_route.to_s.empty?
        return sinatra_route.to_s
      end

      script = env['SCRIPT_NAME'].to_s
      return "#{prefix}#{script}" unless script.empty?

      "#{prefix}_unmatched"
    end

    def record_route(route)
      return if @api_key.empty?

      @mutex.synchronize do
        return if @stopped

        merge_route_locked(route, 1)
        ensure_worker_locked!
      end
    end

    def record_security_event(category:, route:, blocked:, latency_us:, snippet:, rule_id: '', finding_id: '')
      return if @api_key.empty?

      ev = {
        service: @service,
        sdk_runtime: SDK_RUNTIME,
        mode: 'rasp',
        category: category,
        symbol_or_route: route,
        sink_taint_hits: 1,
        symbol_executions: 1,
        blocked: blocked,
        eval_latency_us: latency_us,
        redacted_snippet: snippet
      }
      ev[:rule_id] = rule_id unless rule_id.to_s.empty?
      ev[:finding_id] = finding_id unless finding_id.to_s.empty?
      @mutex.synchronize do
        return if @stopped

        @security_events << ev if @security_events.size < MAX_SECURITY_EVENTS
        ensure_worker_locked!
      end
    end

    def merge_route_locked(route, count)
      if @route_counts.key?(route)
        @route_counts[route] += count
      elsif @route_counts.size < @max_routes
        @route_counts[route] = count
      else
        @route_counts['_other'] += count
      end
    end

    def requeue_pending(counts, sec_events)
      @mutex.synchronize do
        counts.each { |route, cnt| merge_route_locked(route, cnt) } unless counts.nil? || counts.empty?
        if sec_events && !sec_events.empty?
          space = [MAX_SECURITY_EVENTS - @security_events.size, 0].max
          @security_events.concat(sec_events.first(space)) if space > 0
        end
      end
    end

    def ensure_worker_locked!
      return if @worker_pid == Process.pid && @worker&.alive?

      # Reset state cleanly after Puma / Unicorn worker fork.
      if @worker_pid && @worker_pid != Process.pid
        @route_counts = Hash.new(0)
        @security_events = []
      end
      @worker_pid = Process.pid
      @worker = Thread.new { run_worker }
      @worker.name = 'doorgoose-guard-telemetry' if @worker.respond_to?(:name=)
    end

    def drain_pending
      @mutex.synchronize do
        counts = @route_counts.empty? ? {} : @route_counts
        @route_counts = Hash.new(0) unless counts.empty?
        sec = @security_events.empty? ? [] : @security_events
        @security_events = [] unless sec.empty?
        [counts, sec]
      end
    end

    def next_bundle_delay
      base = [@bundle_refresh_interval, 0.01].max
      base + (@bundle_jitter > 0 ? rand * @bundle_jitter : 0.0)
    end

    def run_worker
      http = nil
      poll_bundle = should_poll_bundle?
      refresh_bundle if poll_bundle

      next_flush = monotonic_now + @flush_interval
      next_bundle = poll_bundle ? (monotonic_now + next_bundle_delay) : Float::INFINITY

      loop do
        counts = nil
        sec_events = nil
        do_bundle = false
        should_exit = false

        @mutex.synchronize do
          until @stopped ||
                monotonic_now >= [next_flush, @backoff_until].max ||
                (poll_bundle && monotonic_now >= next_bundle)
            target = [next_flush, @backoff_until].max
            target = [target, next_bundle].min if poll_bundle
            remaining = target - monotonic_now
            break if remaining <= 0

            # ConditionVariable#wait(mutex, timeout) is portable across Ruby 2.7 - 4.0+.
            @cv.wait(@mutex, remaining)
          end

          now = monotonic_now
          if poll_bundle && now >= next_bundle && !@stopped
            do_bundle = true
            next_bundle = now + next_bundle_delay
          end

          has_work = !@route_counts.empty? || !@security_events.empty?
          if has_work && (@stopped || now >= @backoff_until)
            counts = @route_counts
            @route_counts = Hash.new(0)
            sec_events = @security_events
            @security_events = []
          end
          next_flush = now + @flush_interval if now >= next_flush
          should_exit = @stopped && @route_counts.empty? && @security_events.empty?
        end

        refresh_bundle if do_bundle
        if (counts && !counts.empty?) || (sec_events && !sec_events.empty?)
          http = flush_batch(http, counts || {}, sec_events || [], requeue_on_failure: !@stopped)
        end
        break if should_exit
      end
    ensure
      begin
        http&.finish if http&.started?
      rescue StandardError
        nil
      end
    end

    def flush_batch(http, counts, sec_events, requeue_on_failure: true)
      events = []
      unless counts.empty?
        total = counts.values.inject(0, :+)
        events << {
          service: @service,
          category: 'heartbeat',
          sdk_runtime: SDK_RUNTIME,
          mode: @mode == :block ? 'rasp' : 'telemetry',
          symbol_or_route: counts.keys.first.to_s,
          routes: counts,
          total_requests: total,
          symbol_executions: total,
          sink_taint_hits: 0
        }
      end
      events.concat(sec_events) unless sec_events.empty?
      return http if events.empty?

      payload = { events: events }

      if @sender
        resp = @sender.call(payload)
        status = resp.is_a?(Hash) ? resp[:status].to_i : 200
        if status == 429 || status >= 500
          handle_failure(resp[:retry_after], counts, sec_events, requeue_on_failure)
        else
          reset_failures
        end
        return http
      end

      http = open_http(http)
      req = Net::HTTP::Post.new(@uri.request_uri, {
        'Content-Type' => 'application/json',
        'X-Doorgoose-Guard-Key' => @api_key
      })
      req.body = JSON.generate(payload)
      code = nil
      retry_after = nil
      Timeout.timeout(FLUSH_CALL_TIMEOUT_S) do
        http.request(req) do |answer|
          code = answer.code.to_i
          retry_after = answer['Retry-After']
          read_capped_body(answer, MAX_INGEST_RESPONSE_BYTES)
        end
      end
      if code == 429 || code >= 500
        handle_failure(retry_after, counts, sec_events, requeue_on_failure)
      else
        reset_failures
      end
      http
    rescue StandardError
      begin
        http&.finish if http&.started?
      rescue StandardError
        nil
      end
      handle_failure(nil, counts, sec_events, requeue_on_failure)
      nil # Fail-open: reconnect cleanly on next flush
    end

    def handle_failure(raw_retry_after, counts, sec_events, requeue_on_failure)
      tripped = false
      @mutex.synchronize do
        @consecutive_failures += 1
        tripped = @consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD
      end
      apply_backoff(tripped ? MAX_BACKOFF_S : raw_retry_after)
      requeue_pending(counts, sec_events) if requeue_on_failure
    end

    def reset_failures
      @mutex.synchronize { @consecutive_failures = 0 }
    end

    def apply_backoff(raw_retry_after)
      secs = raw_retry_after.to_f
      secs = @flush_interval if secs <= 0
      secs = [secs, MAX_BACKOFF_S].min
      @mutex.synchronize do
        @backoff_until = monotonic_now + secs
      end
    end

    def open_http(existing)
      return existing if existing&.started?

      http = Net::HTTP.new(@uri.host, @uri.port)
      http.use_ssl = (@uri.scheme == 'https')
      http.open_timeout = 1
      http.read_timeout = 1
      http.keep_alive_timeout = 30
      http.start
      http
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def fetch_bundle_http(headers)
      http = Net::HTTP.new(@bundle_uri.host, @bundle_uri.port)
      http.use_ssl = (@bundle_uri.scheme == 'https')
      http.open_timeout = @bundle_timeout
      http.read_timeout = @bundle_timeout
      req = Net::HTTP::Get.new(@bundle_uri.request_uri, headers)
      result = nil
      http.start do |conn|
        conn.request(req) do |res|
          rh = {}
          res.each_header { |k, v| rh[k.downcase] = v.to_s }
          result = [res.code.to_i, rh, read_capped_body(res, MAX_BUNDLE_RESPONSE_BYTES)]
        end
      end
      result
    end

    def read_capped_body(res, limit)
      body = +''.b
      res.read_body do |chunk|
        body << chunk.b
        raise BodyLimitError, 'response body over the limit' if body.bytesize > limit
      end
      body
    end

    def warn_missing_public_key_once
      first = @mutex.synchronize do
        already = @warned_missing_key
        @warned_missing_key = true
        !already
      end
      return unless first

      warn('doorgoose-guard: no public key is configured, so signed rules from the server are not applied')
    end
  end
end
