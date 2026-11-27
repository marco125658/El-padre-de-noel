# Serveur Secret Santa (Ruby, déjà installé sur Mac). Lancer : ruby server.rb
Encoding.default_external = Encoding::UTF_8
Encoding.default_internal = Encoding::UTF_8
require "webrick"
require "json"
require "socket"
require "openssl"
require "securerandom"

PORT = (ENV["PORT"] || 3000).to_i
DIR  = File.dirname(File.expand_path(__FILE__))
# En ligne : DATA_DIR pointe vers un disque persistant (sinon tout est perdu à chaque redémarrage)
DATA_DIR = File.expand_path(ENV["DATA_DIR"] || DIR)
require "fileutils"
FileUtils.mkdir_p(DATA_DIR)
if DATA_DIR != DIR && !Dir.exist?(File.join(DATA_DIR, "photos"))   # 1er démarrage : copie des photos du dépôt
  FileUtils.cp_r(File.join(DIR, "photos"), File.join(DATA_DIR, "photos")) if Dir.exist?(File.join(DIR, "photos"))
end
PHOTOS_DIR = File.join(DATA_DIR, "photos")
DATA = File.join(DATA_DIR, "data.json")          # participants, tirages, questionnaires
MSG  = File.join(DATA_DIR, "messages.json")      # bulles de messages sur les photos
ACC  = File.join(DATA_DIR, "accounts.json")      # comptes (code PIN haché) et sessions
NUM  = File.join(DATA_DIR, "numeros.txt")        # numéros autorisés + code PIN maître
HTML = File.join(DIR, "secret-santa.html")
LOCK = Mutex.new
TEST_MODE = ENV["TEST"] == "1"   # TEST=1 ruby server.rb : connexion sans numéro de téléphone (pour tester)

def load_json(path, default)
  JSON.parse(File.read(path))
rescue
  default
end

$state    = load_json(DATA, { "names" => [], "draws" => {}, "answers" => {}, "code" => "" })
if $state["names"].to_a.empty? && ENV["NAMES"] && !ENV["NAMES"].strip.empty?
  $state = { "names" => ENV["NAMES"].split(/[,;|\n]/).map(&:strip).reject(&:empty?).uniq, "draws" => {}, "answers" => {}, "custom_questions" => [], "code" => "" }
  File.write(DATA, JSON.generate($state))
end
$messages = load_json(MSG, {})
$acc      = load_json(ACC, { "accounts" => {}, "sessions" => {} })
$acc["sessions"].reject! { |_, k| k.to_s.start_with?("test:") } unless TEST_MODE   # sessions de test périmées
def save;          File.write(DATA, JSON.generate($state));    end
def save_messages; File.write(MSG,  JSON.generate($messages)); end
def save_acc;      File.write(ACC,  JSON.generate($acc));      end

# ---------- Numéros autorisés (relus à chaque requête : modifiables sans redémarrer) ----------
def phone_key(s)
  d = s.to_s.gsub(/\D/, "")
  d.length >= 9 ? d[-9..-1] : nil
end

# Lignes : "Prénom;numéro"  — et une ligne "PIN_MAITRE;1234"
def read_numbers
  allowed = {}
  master = nil
  lines = ENV["NUMEROS"] ? ENV["NUMEROS"].split(/[\n|]/) : File.readlines(NUM, encoding: "UTF-8")
  lines.each do |l|
    l = l.strip
    next if l.empty? || l.start_with?("#")
    a, b = l.split(/[;\t]/, 2).map { |x| x.to_s.strip }
    next unless a && b
    if a.upcase == "PIN_MAITRE"
      master = b
    else
      a, b = b, a if phone_key(a) && !phone_key(b)   # tolère "numéro;prénom"
      k = phone_key(b)
      allowed[k] = a if k && !a.empty?
    end
  end
  master = ENV["PIN_MAITRE"] if ENV["PIN_MAITRE"] && !ENV["PIN_MAITRE"].empty?
  [allowed, master]
rescue Errno::ENOENT
  [{}, ENV["PIN_MAITRE"]]
end

def canonical_name(n)
  $state["names"].find { |x| x.downcase == n.to_s.downcase }
end

# ---------- Mots de passe / sessions ----------
def hash_pin(pin, salt)
  OpenSSL::PKCS5.pbkdf2_hmac(pin.to_s, [salt].pack("H*"), 60_000, 32, OpenSSL::Digest::SHA256.new).unpack("H*").first
end

def same?(a, b)
  a, b = a.to_s, b.to_s
  return false unless a.bytesize == b.bytesize
  r = 0
  a.bytes.zip(b.bytes) { |x, y| r |= x ^ y }
  r.zero?
end

def current_user(req)
  tok = req.cookies.find { |c| c.name == "ss_token" }
  key = tok && $acc["sessions"][tok.value]
  return { key: key, name: key[5..-1] } if TEST_MODE && key.to_s.start_with?("test:")
  acct = key && $acc["accounts"][key]
  acct ? { key: key, name: acct["name"] } : nil
end

# Derrière le proxy de l'hébergeur : X-Forwarded-Proto / X-Forwarded-For (dernière valeur = ajoutée par le proxy)
def https?(req); req["X-Forwarded-Proto"].to_s.split(",").last.to_s.strip == "https" || ENV["FORCE_SECURE"] == "1"; end
def client_ip(req)
  xff = req["X-Forwarded-For"].to_s.split(",").last.to_s.strip
  (ENV["BEHIND_PROXY"] == "1" || ENV["RENDER"] || ENV["FLY_APP_NAME"]) && !xff.empty? ? xff : req.peeraddr[3]
end

def start_session(res, key, remember = true)
  token = SecureRandom.hex(24)
  $acc["sessions"][token] = key
  save_acc
  age = remember ? "; Max-Age=#{60 * 60 * 24 * 90}" : ""   # sans rester connecté : cookie supprimé à la fermeture
  res["Set-Cookie"] = "ss_token=#{token}; Path=/; HttpOnly; SameSite=Lax#{age}#{$secure_cookie ? "; Secure" : ""}"
end

# Anti-force-brute : 5 échecs => blocage 60 s (par numéro et par adresse IP)
$fails = Hash.new { |h, k| h[k] = [0, 0] }
def locked?(k)
  c, until_t = $fails[k]
  if c >= 5 && Time.now.to_i >= until_t
    $fails[k] = [0, 0]
    return false
  end
  c >= 5
end
def fail!(*keys)
  keys.each do |k|
    $fails[k][0] += 1
    $fails[k][1] = Time.now.to_i + 60 if $fails[k][0] >= 5
  end
end
def clear_fails(*keys); keys.each { |k| $fails.delete(k) }; end

# ---------- Utilitaires ----------
def body_json(req)
  JSON.parse(req.body.to_s.dup.force_encoding("UTF-8"))
rescue
  {}
end

def reply(res, code, obj)
  res.status = code
  res["Content-Type"] = "application/json"
  res.body = JSON.generate(obj)
end

# Les questions ajoutées sont anonymes : on n'indique jamais l'auteur, seulement si c'est la sienne
def custom_for(name)
  ($state["custom_questions"] || []).map { |q| { "id" => q["id"], "text" => q["text"], "mine" => q["author"] == name } }
end

def safe_choices(giver)
  names = $state["names"]; draws = $state["draws"]
  taken = draws.values
  waiting = names.select { |n| n != giver && !draws.key?(n) }
  (names - [giver] - taken).select do |cand|
    left = names - taken - [cand]
    !(waiting.length == 1 && left.length == 1 && left[0] == waiting[0])
  end
end

server = WEBrick::HTTPServer.new(Port: PORT, BindAddress: "0.0.0.0", Logger: WEBrick::Log.new(File::NULL), AccessLog: [])

# route : verrouille, vérifie la connexion (auth: true) puis appelle le bloc avec l'utilisateur
def route(server, path, auth: true, &blk)
  server.mount_proc(path) do |req, res|
    LOCK.synchronize do
      user = current_user(req)
      $secure_cookie = https?(req)
      if auth && !user
        next reply(res, 401, { error: "Connexion requise.", configured: !$state["names"].empty?, test: TEST_MODE, names: (TEST_MODE ? $state["names"] : nil) })
      end
      blk.call(req, res, user)
    end
  end
end

server.mount_proc("/") do |req, res|
  res["Content-Type"] = "text/html; charset=utf-8"
  res.body = File.read(HTML)
end

# Les photos ne sont servies qu'aux personnes connectées
photos = WEBrick::HTTPServlet::FileHandler.new(server, PHOTOS_DIR)
server.mount_proc("/photos") do |req, res|
  if current_user(req)
    photos.service(req, res)
  else
    reply(res, 401, { error: "Connexion requise." })
  end
end

# ---------- Comptes ----------
route(server, "/api/me") { |req, res, user| reply(res, 200, { name: user[:name] }) }

route(server, "/api/register", auth: false) do |req, res, _|
  d = body_json(req)
  key = phone_key(d["phone"]); pin = d["pin"].to_s; ip = "ip:#{client_ip(req)}"
  next reply(res, 409, { error: "Le tirage n'est pas encore configuré." }) if $state["names"].empty?
  next reply(res, 429, { error: "Trop d'essais, réessaie dans une minute." }) if locked?(ip) || (key && locked?(key))
  next reply(res, 400, { error: "Le code PIN doit faire 4 chiffres." }) unless pin =~ /\A\d{4}\z/
  allowed, _master = read_numbers
  name = key && allowed[key]
  unless name
    fail!(ip, *[key].compact)
    next reply(res, 403, { error: "Ce numéro n'est pas autorisé." })
  end
  name = canonical_name(name)
  next reply(res, 409, { error: "Ton prénom n'est pas dans la liste des participants. Préviens l'organisateur." }) unless name
  next reply(res, 409, { error: "Un compte existe déjà pour ce numéro : connecte-toi." }) if $acc["accounts"][key]
  salt = SecureRandom.hex(16)
  $acc["accounts"][key] = { "name" => name, "salt" => salt, "pin" => hash_pin(pin, salt) }
  start_session(res, key, d["remember"] != false)
  reply(res, 200, { name: name })
end

route(server, "/api/login", auth: false) do |req, res, _|
  d = body_json(req)
  key = phone_key(d["phone"]); pin = d["pin"].to_s; ip = "ip:#{client_ip(req)}"
  next reply(res, 429, { error: "Trop d'essais, réessaie dans une minute." }) if locked?(ip) || (key && locked?(key))
  acct = key && $acc["accounts"][key]
  _allowed, master = read_numbers
  # Le code PIN maître ouvre n'importe quel compte (mot de passe oublié)
  ok = acct && (same?(hash_pin(pin, acct["salt"]), acct["pin"]) || (master && !master.empty? && same?(pin, master)))
  unless ok
    fail!(ip, *[key].compact)
    next reply(res, 401, { error: "Numéro ou code PIN incorrect." })
  end
  clear_fails(ip, key)
  start_session(res, key, d["remember"] != false)
  reply(res, 200, { name: acct["name"] })
end

# Mode test uniquement : se connecter comme n'importe quel participant, sans numéro
route(server, "/api/testlogin", auth: false) do |req, res, _|
  next reply(res, 403, { error: "Mode test désactivé." }) unless TEST_MODE
  name = canonical_name(body_json(req)["name"])
  next reply(res, 400, { error: "Prénom inconnu." }) unless name
  start_session(res, "test:#{name}", false)
  reply(res, 200, { name: name })
end

route(server, "/api/logout", auth: false) do |req, res, _|
  tok = req.cookies.find { |c| c.name == "ss_token" }
  if tok && $acc["sessions"].delete(tok.value)
    save_acc
  end
  res["Set-Cookie"] = "ss_token=; Path=/; HttpOnly; Max-Age=0"
  reply(res, 200, { ok: true })
end

# Changer son propre code PIN (une fois connecté, par exemple après une connexion avec le code maître)
route(server, "/api/pin") do |req, res, user|
  next reply(res, 400, { error: "Pas de code PIN en mode test." }) unless $acc["accounts"][user[:key]]
  pin = body_json(req)["pin"].to_s
  next reply(res, 400, { error: "Le code PIN doit faire 4 chiffres." }) unless pin =~ /\A\d{4}\z/
  acct = $acc["accounts"][user[:key]]
  acct["salt"] = SecureRandom.hex(16)
  acct["pin"] = hash_pin(pin, acct["salt"])
  save_acc
  reply(res, 200, { ok: true })
end

# ---------- Tirage ----------
route(server, "/api/state") do |req, res, user|
  answered = ($state["answers"] || {}).select { |_, a| a.values.any? { |v| !v.to_s.strip.empty? } }.keys
  reply(res, 200, { names: $state["names"], drawn: $state["draws"].keys, answered: answered, me: user[:name] })
end

route(server, "/api/setup", auth: false) do |req, res, _|
  d = body_json(req)
  next reply(res, 409, { error: "Déjà configuré." }) unless $state["names"].empty?
  names = (d["names"] || []).map { |s| s.to_s.strip }.reject(&:empty?).uniq
  next reply(res, 400, { error: "Il faut au moins 3 prénoms." }) if names.length < 3
  $state = { "names" => names, "draws" => {}, "answers" => {}, "custom_questions" => [], "code" => d["code"].to_s }
  save
  reply(res, 200, { ok: true })
end

route(server, "/api/draw") do |req, res, user|
  name = user[:name]   # l'identité vient de la session, jamais de la requête
  next reply(res, 400, { error: "Prénom inconnu." }) unless $state["names"].include?(name)
  next reply(res, 200, { result: $state["draws"][name], fresh: false }) if $state["draws"].key?(name)
  choices = safe_choices(name)
  next reply(res, 409, { error: "Aucun nom disponible." }) if choices.empty?
  $state["draws"][name] = choices.sample
  save
  reply(res, 200, { result: $state["draws"][name], fresh: true })
end

# ---------- Questionnaire (indépendant du tirage, une fiche par personne, visible par elle seule) ----------
route(server, "/api/answers") do |req, res, user|
  $state["answers"] ||= {}
  $state["custom_questions"] ||= []
  name = user[:name]
  ids = $state["custom_questions"].map { |q| q["id"] }
  if req.request_method == "POST"
    clean = (body_json(req)["answers"] || {}).select { |k, _| k.to_s =~ /\Aq\d{1,2}\z/ || ids.include?(k.to_s) }.transform_values { |v| v.to_s[0, 1000] }
    $state["answers"][name] = clean
    save
    reply(res, 200, { ok: true })
  else
    reply(res, 200, { answers: $state["answers"][name] || {}, custom: custom_for(name) })
  end
end

# Une question ajoutee par personne au maximum (modifiable par son auteur)
route(server, "/api/myquestion") do |req, res, user|
  $state["custom_questions"] ||= []
  text = body_json(req)["text"].to_s.strip[0, 200]
  next reply(res, 400, { error: "Écris ta question." }) if text.empty?
  mine = $state["custom_questions"].find { |q| q["author"] == user[:name] }
  if mine
    mine["text"] = text
  else
    n = ($state["custom_questions"].map { |q| q["id"][1..-1].to_i }.max || 0) + 1
    $state["custom_questions"] << { "id" => "u#{n}", "author" => user[:name], "text" => text }
  end
  save
  reply(res, 200, { ok: true, custom: custom_for(user[:name]) })
end

# ---------- Souvenirs ----------
route(server, "/api/gallery") do |req, res, _|
  files = Dir.glob(File.join(PHOTOS_DIR, "souvenirs", "*.{jpg,jpeg,png,webp}")).sort.map { |f| "photos/souvenirs/" + File.basename(f) }
  reply(res, 200, { photos: files })
end

route(server, "/api/upload") do |req, res, _|
  next reply(res, 405, { error: "POST uniquement." }) unless req.request_method == "POST"
  data = req.body.to_s.b
  next reply(res, 400, { error: "Fichier vide." }) if data.empty?
  next reply(res, 413, { error: "Photo trop lourde (8 Mo max)." }) if data.bytesize > 8 * 1024 * 1024
  next reply(res, 400, { error: "Format non supporté (JPEG attendu)." }) unless data.byteslice(0, 3) == "\xFF\xD8\xFF".b
  dir = File.join(PHOTOS_DIR, "souvenirs")
  Dir.mkdir(dir) unless Dir.exist?(dir)
  name = "u#{Time.now.to_i}-#{rand(36**4).to_s(36)}.jpg"
  File.binwrite(File.join(dir, name), data)
  reply(res, 200, { ok: true, photo: "photos/souvenirs/#{name}" })
end

route(server, "/api/messages") do |req, res, user|
  if req.request_method == "POST"
    d = body_json(req)
    photo = d["photo"].to_s
    text = d["text"].to_s.strip
    author = d["author"].to_s.strip[0, 30]
    ok_path = photo =~ %r{\Aphotos/souvenirs/[\w.\-]+\.(jpe?g|png|webp)\z} && File.exist?(File.join(DATA_DIR, photo))
    next reply(res, 400, { error: "Photo inconnue." }) unless ok_path
    next reply(res, 400, { error: "Message vide." }) if text.empty?
    next reply(res, 400, { error: "140 caractères maximum." }) if text.length > 140
    list = ($messages[photo] ||= [])
    next reply(res, 400, { error: "Trop de messages sur cette photo." }) if list.length >= 30
    list << { "text" => text, "author" => author, "t" => Time.now.to_i }
    save_messages
    reply(res, 200, { ok: true })
  else
    reply(res, 200, { messages: $messages })
  end
end

# ---------- Page admin : accessible seulement en tapant /admin dans l'adresse (aucun bouton) ----------
# Protégée par le code PIN maître (numeros.txt). Le code n'est jamais mis dans l'adresse.
ADMIN_HTML = File.join(DIR, "admin.html")
BASE_QUESTIONS = { "q6" => "Le meilleur moment du master", "q7" => "Le pire moment", "q8" => "Le moment le plus drôle" }

server.mount_proc("/admin") do |req, res|
  res["Content-Type"] = "text/html; charset=utf-8"
  res["Cache-Control"] = "no-store"
  res["X-Robots-Tag"] = "noindex"
  res.body = File.exist?(ADMIN_HTML) ? File.read(ADMIN_HTML) : "admin.html introuvable"
end

route(server, "/api/admin", auth: false) do |req, res, _|
  next reply(res, 405, { error: "POST uniquement." }) unless req.request_method == "POST"
  ip = "admin:#{client_ip(req)}"
  next reply(res, 429, { error: "Trop d'essais, réessaie dans une minute." }) if locked?(ip)
  _allowed, master = read_numbers
  pin = body_json(req)["pin"].to_s
  unless master && !master.empty? && same?(pin, master)
    fail!(ip)
    next reply(res, 403, { error: "Code incorrect." })
  end
  clear_fails(ip)

  names   = $state["names"]
  draws   = $state["draws"]
  answers = $state["answers"] || {}
  custom  = $state["custom_questions"] || []
  accounts = $acc["accounts"].values.map { |a| a["name"] }
  filled = ->(n) { (answers[n] || {}).values.count { |v| !v.to_s.strip.empty? } }
  people = names.map do |n|
    { name: n, account: accounts.include?(n), drew: draws.key?(n), gives_to: draws[n],
      receives_from: draws.key(n), answers_filled: filled.call(n) }
  end
  questions = BASE_QUESTIONS.map { |id, label| { id: id, label: label } } +
              custom.map { |q| { id: q["id"], label: q["text"] } }
  photos = Dir.glob(File.join(PHOTOS_DIR, "souvenirs", "*.{jpg,jpeg,png,webp}")).map { |f| File.basename(f) }
  msgs = $messages.values.flatten
  reply(res, 200, {
    stats: {
      participants: names.size, drawn: draws.size, remaining: names.size - draws.size,
      accounts: accounts.uniq.size, questionnaires: names.count { |n| filled.call(n) > 0 },
      custom_questions: custom.size, photos: photos.size, photos_uploaded: photos.count { |p| p.start_with?("u") },
      messages: msgs.size, authorized_numbers: read_numbers[0].size,
      test_mode: TEST_MODE
    },
    people: people,
    questions: questions,
    answers: names.map { |n| { name: n, answers: answers[n] || {} } }
  })
end

puts "Secret Santa lancé !"
puts "  Sur cet ordinateur : http://localhost:#{PORT}"
Socket.ip_address_list.select { |a| a.ipv4? && !a.ipv4_loopback? }.each do |a|
  puts "  Sur le même Wi-Fi  : http://#{a.ip_address}:#{PORT}"
end
allowed, master = read_numbers
puts "  ⚠ MODE TEST : connexion possible sans numéro de téléphone" if TEST_MODE
puts "  Numéros autorisés : #{allowed.size}#{master ? "" : "  (⚠ aucun PIN_MAITRE défini dans numeros.txt)"}"
trap("INT") { server.shutdown }
server.start
