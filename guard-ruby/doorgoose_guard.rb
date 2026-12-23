# frozen_string_literal: true

# Doorgoose Guard Middleware for Ruby / Rails (Apache-2.0)
#
# Sub-millisecond fail-open in-app RASP (SQLi, XSS, Path Traversal, AI Prompt Injection
# + non-reversible secret redaction) and non-blocking route telemetry Rack middleware
# (Ruby 3.0+ compatible).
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

require 'json'
require 'net/http'
require 'uri'
require 'weakref'

unless defined?(DoorgooseGuardMiddleware)
  class DoorgooseGuardMiddleware
    DEFAULT_ENDPOINT          = 'https://app.doorgoose.com/api/v1/guard/ingest'
    FLUSH_INTERVAL_S          = 15.0
    MAX_ROUTES                = 100
    MAX_SECURITY_EVENTS       = 250
    MAX_BACKOFF_S             = 60.0
    CIRCUIT_BREAKER_THRESHOLD = 3
    SDK_RUNTIME               = 'guard-ruby'

    SQLI_RE             = /(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|'\s*or\s*'1'\s*=\s*'1)/i
    XSS_RE              = /(<\s*script\b[^<>]*>|(?:^|[\s"'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]*\bon(?:error|load|focus|toggle|mouseover)\s*=)/i
    PATH_TRAVERSAL_RE   = %r{(\.\.[/\\]|/etc/passwd|/etc/shadow|%2e%2e%2f)}i
    PROMPT_INJECTION_RE = /(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy|exfiltrate\s+secrets)/i
    AWS_KEY_RE          = /AKIA[0-9A-Z]{16}/
    STRIPE_KEY_RE       = /sk_(?:live|test)_[A-Za-z0-9]{16,}/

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
        cur = raw.to_s
        2.times do
          nxt = cur.tr('+', ' ').gsub(/%([0-9a-fA-F]{2})/) { Regexp.last_match(1).to_i(16).chr(Encoding::UTF_8) }
          break if nxt == cur

          cur = nxt
        end
        cur
      rescue StandardError
        raw.to_s
      end
    end

    attr_reader :mode

    def initialize(app, service:, api_key: ENV.fetch('DOORGOOSE_GUARD_KEY', ''), endpoint: DEFAULT_ENDPOINT,
                   mode: :monitor, flush_interval: FLUSH_INTERVAL_S, max_routes: MAX_ROUTES, sender: nil)
      @app                  = app
      @service              = service.to_s
      @api_key              = api_key.to_s
      @uri                  = URI(endpoint)
      @mode                 = normalize_mode(mode)
      @flush_interval       = [flush_interval.to_f, 0.05].max
      @max_routes           = [max_routes.to_i, 1].max
      @sender               = sender
      @mutex                = Mutex.new
      @cv                   = ConditionVariable.new
      @route_counts         = Hash.new(0)
      @security_events      = []
      @worker_pid           = nil
      @worker               = nil
      @stopped              = false
      @backoff_until        = 0.0
      @consecutive_failures = 0
      self.class.register_for_shutdown(self)
    end

    def inspect_request(method, route, payload)
      start_ns = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      raw = payload.to_s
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
      full_route = method.to_s.empty? ? route.to_s : "#{method.to_s.upcase} #{route}"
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
          raw_path = env['PATH_INFO'].to_s
          qs = env['QUERY_STRING'].to_s
          target = qs.empty? ? raw_path : "#{raw_path}?#{qs}"
          unless target.empty?
            dec = inspect_request('', route_template(env), target)
            unless dec[:allowed]
              record_route(route_template(env))
              body = JSON.generate({
                error: 'blocked_by_doorgoose_guard',
                category: dec[:category],
                service: @service
              })
              return [403, { 'Content-Type' => 'application/json' }, [body]]
            end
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

    def record_security_event(category:, route:, blocked:, latency_us:, snippet:)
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

    def run_worker
      http = nil
      next_flush = monotonic_now + @flush_interval

      loop do
        counts = nil
        sec_events = nil
        should_exit = false

        @mutex.synchronize do
          until @stopped || monotonic_now >= [next_flush, @backoff_until].max
            target = [next_flush, @backoff_until].max
            remaining = target - monotonic_now
            break if remaining <= 0

            # ConditionVariable#wait(mutex, timeout) is portable across Ruby 2.7 - 4.0+.
            @cv.wait(@mutex, remaining)
          end

          has_work = !@route_counts.empty? || !@security_events.empty?
          if has_work && (@stopped || monotonic_now >= @backoff_until)
            counts = @route_counts
            @route_counts = Hash.new(0)
            sec_events = @security_events
            @security_events = []
          end
          next_flush = monotonic_now + @flush_interval
          should_exit = @stopped && @route_counts.empty? && @security_events.empty?
        end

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
      res = http.request(req)
      code = res.code.to_i
      if code == 429 || code >= 500
        handle_failure(res['Retry-After'], counts, sec_events, requeue_on_failure)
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
  end
end
