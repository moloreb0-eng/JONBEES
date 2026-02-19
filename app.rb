require 'sinatra'
require 'json'
require 'bcrypt'
require 'net/http'
require 'uri'
require 'net/smtp'
require 'securerandom'
require 'time'

enable :sessions
set :bind, '0.0.0.0'
set :port, 4567
set :public_folder, File.dirname(__FILE__)
set :static, true
set :session_secret, ENV.fetch('SESSION_SECRET', 'jonbees_secret_2026')

MAX_ADMIN_ACCOUNTS = 10

admin_boot_password = ENV['ADMIN_PASSWORD'].to_s.strip
if admin_boot_password.empty?
  admin_boot_password = SecureRandom.base58(18)
  warn '[SECURITY] ADMIN_PASSWORD is not set. Generated a temporary admin password for this process.'
  warn "[SECURITY] Temporary admin password: #{admin_boot_password}"
end

USERS = {
  'admin' => {
    username: 'admin',
    name: 'System Admin',
    email: ENV.fetch('ADMIN_EMAIL', 'admin@jonbees.local').to_s.strip.downcase,
    role: 'admin',
    password_hash: BCrypt::Password.create(admin_boot_password),
    phone: ENV['ADMIN_PHONE'].to_s.strip
  }
}

LOGIN_PROFILES = Hash.new do |hash, key|
  hash[key] = {
    failed_attempts: 0,
    last_ip: nil,
    last_ua: nil,
    last_hour: nil,
    known_ips: []
  }
end

ACCESS_CODE_CHALLENGES = {}
LOGIN_RATE_LIMITS = {}
CODE_RESEND_LIMITS = {}
ACCOUNT_LOCKOUTS = {}
CONTENT_ITEMS = []

helpers do
  def parse_payload
    JSON.parse(request.body.read)
  rescue JSON::ParserError
    {}
  end

  def request_ip
    request.env['HTTP_X_FORWARDED_FOR']&.split(',')&.first&.strip || request.ip
  end

  def json_response(payload, code = 200)
    status code
    payload.to_json
  end

  def normalize_username(value)
    value.to_s.strip.downcase
  end

  def valid_username?(value)
    !!(value =~ /\A[a-z0-9_.-]{3,32}\z/)
  end

  def valid_phone?(value)
    !!(value =~ /\A\+[1-9]\d{7,14}\z/)
  end

  def valid_access_code?(value)
    !!(value =~ /\A\d{6}\z/)
  end

  def valid_email?(value)
    !!(value =~ /\A[^\s@]+@[^\s@]+\.[^\s@]+\z/)
  end

  def valid_name?(value)
    cleaned = value.to_s.strip
    !cleaned.empty? && cleaned.length <= 80
  end

  def find_user_by_identifier(identifier)
    normalized = normalize_username(identifier)
    USERS[normalized] || USERS.values.find { |user| user[:email].to_s.downcase == normalized }
  end

  def username_from_email(email)
    base = email.to_s.downcase.split('@').first.gsub(/[^a-z0-9_.-]/, '')
    base = 'student' if base.empty?
    candidate = base
    sequence = 2

    while USERS.key?(candidate)
      candidate = "#{base}#{sequence}"
      sequence += 1
    end

    candidate
  end

  def with_rate_limit!(store, key, limit:, window_seconds:)
    now = Time.now
    bucket = store[key]

    if bucket.nil? || now >= bucket[:reset_at]
      store[key] = { count: 1, reset_at: now + window_seconds }
      return true
    end

    bucket[:count] += 1
    bucket[:count] <= limit
  end

  def lock_account!(username, seconds = 600)
    ACCOUNT_LOCKOUTS[username] = Time.now + seconds
  end

  def locked_out?(username)
    until_time = ACCOUNT_LOCKOUTS[username]
    return false if until_time.nil?

    if Time.now >= until_time
      ACCOUNT_LOCKOUTS.delete(username)
      false
    else
      true
    end
  end

  def lockout_remaining_seconds(username)
    until_time = ACCOUNT_LOCKOUTS[username]
    return 0 if until_time.nil?

    remaining = (until_time - Time.now).to_i
    remaining.positive? ? remaining : 0
  end

  def current_user
    username = session[:user].to_s
    return nil if username.empty?

    USERS[username]
  end

  def require_authenticated_user!
    user = current_user
    return user if user

    halt json_response({ success: false, message: 'Нэвтэрч орно уу.' }, 401)
  end

  def risk_assessment(username)
    profile = LOGIN_PROFILES[username]
    score = 0
    reasons = []

    current_ip = request_ip
    current_ua = request.user_agent.to_s
    current_hour = Time.now.hour

    if profile[:last_ip] && profile[:last_ip] != current_ip
      score += 35
      reasons << 'ip_change'
    end

    if !profile[:known_ips].empty? && !profile[:known_ips].include?(current_ip)
      score += 20
      reasons << 'new_location_pattern'
    end

    if profile[:last_ua] && profile[:last_ua] != current_ua
      score += 25
      reasons << 'device_change'
    end

    if current_hour < 6 || current_hour > 23
      score += 25
      reasons << 'off_hours'
    end

    if profile[:failed_attempts] >= 2
      score += 30
      reasons << 'recent_failures'
    end

    { score: score, reasons: reasons }
  end

  def ai_smart_access_decision(username, base_risk)
    default_decision = {
      require_sms: base_risk[:score] >= 45,
      final_score: base_risk[:score],
      reason: 'rule_based',
      decision_source: 'rules'
    }

    api_key = ENV['OPENAI_API_KEY'].to_s.strip
    return default_decision if api_key.empty?

    profile = LOGIN_PROFILES[username]
    current_context = {
      username: username,
      ip_changed: profile[:last_ip] && profile[:last_ip] != request_ip,
      device_changed: profile[:last_ua] && profile[:last_ua] != request.user_agent.to_s,
      off_hours: (Time.now.hour < 6 || Time.now.hour > 23),
      failed_attempts: profile[:failed_attempts],
      base_score: base_risk[:score],
      base_reasons: base_risk[:reasons]
    }

    uri = URI.parse('https://api.openai.com/v1/chat/completions')
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    http.open_timeout = 4
    http.read_timeout = 6

    model_name = ENV.fetch('OPENAI_MODEL', 'gpt-4o-mini')
    system_prompt = 'You are a security risk engine. Return JSON only with keys: require_sms (boolean), final_score (0-100 integer), reason (short snake_case).'
    user_prompt = "Assess login risk from this JSON context: #{current_context.to_json}. Recommend whether SMS step-up authentication is required."

    request_body = {
      model: model_name,
      temperature: 0,
      messages: [
        { role: 'system', content: system_prompt },
        { role: 'user', content: user_prompt }
      ]
    }

    http_request = Net::HTTP::Post.new(uri.request_uri)
    http_request['Content-Type'] = 'application/json'
    http_request['Authorization'] = "Bearer #{api_key}"
    http_request.body = request_body.to_json

    response = http.request(http_request)
    return default_decision unless response.code.to_i.between?(200, 299)

    parsed = JSON.parse(response.body)
    raw_content = parsed.dig('choices', 0, 'message', 'content')
    raw_content = raw_content.map { |part| part['text'] }.join("\n") if raw_content.is_a?(Array)
    raw_content = raw_content.to_s
    extracted_json = raw_content[/\{[\s\S]*\}/]
    return default_decision if extracted_json.to_s.empty?

    ai_result = JSON.parse(extracted_json)
    ai_score = ai_result['final_score'].to_i
    ai_score = 0 if ai_score.negative?
    ai_score = 100 if ai_score > 100

    {
      require_sms: !!ai_result['require_sms'],
      final_score: ai_score,
      reason: ai_result['reason'].to_s.strip.empty? ? 'ai_policy' : ai_result['reason'].to_s,
      decision_source: 'ai'
    }
  rescue StandardError
    default_decision
  end

  def send_access_code_email(to_email, code)
    smtp_address = ENV['SMTP_ADDRESS'].to_s.strip
    smtp_port = ENV.fetch('SMTP_PORT', '587').to_i
    smtp_username = ENV['SMTP_USERNAME'].to_s.strip
    smtp_password = ENV['SMTP_PASSWORD'].to_s.strip
    from_email = ENV.fetch('SMTP_FROM', smtp_username.empty? ? 'no-reply@jonbees.local' : smtp_username).to_s.strip

    return false if smtp_address.empty? || smtp_username.empty? || smtp_password.empty?

    subject = 'JonBees Access Code'
    body = "Таны JonBees нэвтрэх код: #{code}\nКод 15 минут хүчинтэй."

    message = <<~EMAIL
      From: JonBees <#{from_email}>
      To: <#{to_email}>
      Subject: #{subject}

      #{body}
    EMAIL

    Net::SMTP.start(smtp_address, smtp_port, 'localhost', smtp_username, smtp_password, :plain) do |smtp|
      smtp.send_message(message, from_email, to_email)
    end

    true
  rescue StandardError
    false
  end

  def issue_access_code_challenge(user)
    username = user[:username]
    code = format('%06d', rand(1_000_000))

    ACCESS_CODE_CHALLENGES[username] = {
      code_hash: BCrypt::Password.create(code),
      expires_at: Time.now + 900,
      attempts: 0,
      email: user[:email]
    }

    delivered = send_access_code_email(user[:email], code)
    puts "DEV EMAIL код (#{username} / #{user[:email]}): #{code}" if !delivered && settings.development?
    delivered
  end

  def mark_login_success(username)
    profile = LOGIN_PROFILES[username]
    profile[:failed_attempts] = 0
    profile[:last_ip] = request_ip
    profile[:last_ua] = request.user_agent.to_s
    profile[:last_hour] = Time.now.hour
    profile[:known_ips] << request_ip unless profile[:known_ips].include?(request_ip)
    profile[:known_ips] = profile[:known_ips].last(20)
    ACCOUNT_LOCKOUTS.delete(username)
  end

  def clear_pending_auth
    session.delete(:pending_user)
    session.delete(:pending_email)
  end

  def admin_count
    USERS.values.count { |user| user[:role] == 'admin' }
  end
end

before do
  headers(
    'Cache-Control' => 'no-store',
    'X-Content-Type-Options' => 'nosniff',
    'X-Frame-Options' => 'DENY',
    'Referrer-Policy' => 'strict-origin-when-cross-origin',
    'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()'
  )
end

get '/' do
  send_file File.join(settings.public_folder, 'index.html')
end

post '/api/login' do
  content_type :json

  payload = parse_payload

  username = normalize_username(payload['username'].to_s.empty? ? payload['email'] : payload['username'])
  password = payload['password'].to_s

  unless with_rate_limit!(LOGIN_RATE_LIMITS, "login:#{request_ip}", limit: 20, window_seconds: 300)
    return json_response({ success: false, message: 'Хэт олон хүсэлт илгээгдсэн байна. 5 минут хүлээгээд дахин оролдоно уу.' }, 429)
  end

  if username.empty? || password.empty?
    return json_response({ success: false, message: 'Нэвтрэх мэдээллээ бүрэн оруулна уу.' }, 400)
  end

  unless valid_username?(username) || valid_email?(username)
    return json_response({ success: false, message: 'Хэрэглэгчийн нэр эсвэл имэйл формат буруу байна.' }, 400)
  end

  if locked_out?(username)
    remaining = lockout_remaining_seconds(username)
    return json_response({ success: false, message: "Энэ бүртгэл түр түгжигдсэн байна. #{remaining} секундийн дараа оролдоно уу." }, 423)
  end

  user_record = find_user_by_identifier(username)
  stored_hash = user_record&.dig(:password_hash)
  profile_key = user_record ? user_record[:username] : username
  profile = LOGIN_PROFILES[profile_key]

  if stored_hash && BCrypt::Password.new(stored_hash) == password
    risk = risk_assessment(profile_key)
    ai_decision = ai_smart_access_decision(profile_key, risk)

    issue_access_code_challenge(user_record)
    session[:pending_user] = user_record[:username]
    session[:pending_email] = user_record[:email]

    json_response({
      success: true,
      requiresAccessCode: true,
      riskScore: risk[:score],
      finalRiskScore: ai_decision[:final_score],
      riskReason: ai_decision[:reason],
      decisionSource: ai_decision[:decision_source],
      message: 'Нэвтрэх код таны имэйл рүү илгээгдлээ. 15 минутын дотор баталгаажуулна уу.'
    })
  else
    profile[:failed_attempts] += 1

    if profile[:failed_attempts] >= 5
      lock_account!(username, 600)
      return json_response({ success: false, message: 'Нэвтрэх оролдлого хэтэрлээ. Бүртгэл 10 минут түгжигдлээ.' }, 423)
    end

    json_response({ success: false, message: 'Хэрэглэгчийн нэр эсвэл нууц үг буруу байна.' }, 401)
  end
end

post '/api/register' do
  content_type :json
  payload = parse_payload

  name = payload['name'].to_s.strip
  email = payload['email'].to_s.strip.downcase
  password = payload['password'].to_s
  master_code = payload['masterCode'].to_s.strip

  if !valid_name?(name) || !valid_email?(email) || password.length < 6
    return json_response({ success: false, message: 'Нэр, имэйл, нууц үгээ зөв оруулна уу (нууц үг дор хаяж 6 тэмдэгт).' }, 400)
  end

  existing = USERS.values.find { |user| user[:email] == email }
  return json_response({ success: false, message: 'Энэ имэйл бүртгэлтэй байна.' }, 400) if existing

  role = 'student'
  if !master_code.empty?
    if master_code != ENV.fetch('MASTER_CODE', 'jonbees-master-2026')
      return json_response({ success: false, message: 'Master code буруу байна.' }, 400)
    end

    if admin_count >= MAX_ADMIN_ACCOUNTS
      return json_response({ success: false, message: 'Admin бүртгэлийн дээд хязгаарт хүрсэн байна.' }, 400)
    end

    role = 'admin'
  end

  username = username_from_email(email)
  USERS[username] = {
    username: username,
    name: name,
    email: email,
    role: role,
    password_hash: BCrypt::Password.create(password),
    phone: ''
  }

  json_response({
    success: true,
    role: role,
    username: username,
    message: "#{role} эрхтэй хэрэглэгч амжилттай бүртгэгдлээ."
  })
end

post '/api/send-access-code' do
  content_type :json
  username = normalize_username(session[:pending_user])

  unless with_rate_limit!(CODE_RESEND_LIMITS, "access-code:#{request_ip}:#{username}", limit: 5, window_seconds: 300)
    return json_response({ success: false, message: 'Код дахин илгээх хүсэлт хэтэрсэн байна. Дараа дахин оролдоно уу.' }, 429)
  end

  if username.empty?
    return json_response({ success: false, message: 'Эхлээд нэвтрэх хүсэлтээ шалгана уу.' }, 400)
  end

  user = USERS[username]
  if user.nil?
    clear_pending_auth
    return json_response({ success: false, message: 'Хэрэглэгч олдсонгүй. Дахин нэвтэрнэ үү.' }, 400)
  end

  issue_access_code_challenge(user)
  session[:pending_email] = user[:email]

  json_response({ success: true, message: 'Нэвтрэх код дахин илгээгдлээ.' })
end

post '/api/verify-access-code' do
  content_type :json
  payload = parse_payload

  username = normalize_username(session[:pending_user])
  code = payload['code'].to_s.strip

  if username.empty? || code.empty?
    return json_response({ success: false, message: 'Кодоо бүрэн оруулна уу.' }, 400)
  end

  unless valid_access_code?(code)
    return json_response({ success: false, message: 'Нэвтрэх код 6 оронтой тоо байх ёстой.' }, 400)
  end

  challenge = ACCESS_CODE_CHALLENGES[username]
  if challenge.nil?
    return json_response({ success: false, message: 'Идэвхтэй нэвтрэх код олдсонгүй.' }, 400)
  end

  if Time.now > challenge[:expires_at]
    ACCESS_CODE_CHALLENGES.delete(username)
    return json_response({ success: false, message: 'Кодын хугацаа дууссан байна. Дахин код авна уу.' }, 401)
  end

  challenge[:attempts] += 1
  if challenge[:attempts] > 5
    ACCESS_CODE_CHALLENGES.delete(username)
    clear_pending_auth
    return json_response({ success: false, message: 'Оролтын тоо хэтэрсэн. Дахин нэвтэрнэ үү.' }, 429)
  end

  if BCrypt::Password.new(challenge[:code_hash]) == code
    session[:user] = username
    clear_pending_auth
    ACCESS_CODE_CHALLENGES.delete(username)
    mark_login_success(username)
    user = USERS[username]
    return json_response({ success: true, role: user[:role], message: 'Код баталгаажуулалт амжилттай. Нэвтэрлээ.' })
  end

  json_response({ success: false, message: 'Нэвтрэх код буруу байна.' }, 401)
end

post '/api/logout' do
  content_type :json
  username = session[:pending_user].to_s
  ACCESS_CODE_CHALLENGES.delete(username) unless username.empty?
  session.clear
  json_response({ success: true, message: 'Системээс гарлаа.' })
end

post '/api/content' do
  content_type :json
  user = require_authenticated_user!

  if user[:role] != 'admin'
    return json_response({ success: false, message: 'Зөвхөн админ контент оруулах эрхтэй.' }, 403)
  end

  payload = parse_payload
  title = payload['title'].to_s.strip
  body = payload['body'].to_s.strip
  link = payload['link'].to_s.strip

  if title.empty? || body.empty?
    return json_response({ success: false, message: 'Гарчиг болон агуулгаа бөглөнө үү.' }, 400)
  end

  item = {
    id: SecureRandom.uuid,
    title: title,
    body: body,
    link: link,
    createdBy: user[:username],
    createdAt: Time.now.utc.iso8601
  }

  CONTENT_ITEMS << item
  json_response({ success: true, message: 'Контент амжилттай нэмэгдлээ.', item: item })
end

get '/api/content' do
  content_type :json
  user = require_authenticated_user!

  json_response({
    success: true,
    role: user[:role],
    items: CONTENT_ITEMS.sort_by { |item| item[:createdAt] }.reverse
  })
end

get '/api/session' do
  content_type :json
  if session[:user]
    user = USERS[session[:user]]
    json_response({ loggedIn: true, user: session[:user], role: user&.dig(:role), email: user&.dig(:email) })
  elsif session[:pending_user]
    json_response({ loggedIn: false, pendingAccessCode: true, user: session[:pending_user], email: session[:pending_email] })
  else
    json_response({ loggedIn: false })
  end
end
