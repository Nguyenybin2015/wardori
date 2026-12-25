class AccountsController < ApplicationController
  # ruleid: wdr-rb-csrf-protection-disabled
  skip_before_action :verify_authenticity_token
  # ok: wdr-rb-csrf-protection-disabled
  skip_before_action :verify_authenticity_token, only: [:webhook]

  def create
    # ruleid: wdr-rb-mass-assignment
    User.create(params.require(:user).permit!)
    # ok: wdr-rb-mass-assignment
    User.create(params.require(:user).permit(:name, :email))
    # ruleid: wdr-rb-insecure-cookie
    cookies[:session] = { value: id, secure: false }
    # ok: wdr-rb-insecure-cookie
    cookies[:session] = { value: id, secure: true, httponly: true }
  end
end

# ruleid: wdr-rb-weak-hash
Digest::MD5.hexdigest(data)
# ok: wdr-rb-weak-hash
Digest::SHA256.hexdigest(data)

# ruleid: wdr-rb-weak-cipher
OpenSSL::Cipher.new("aes-128-ecb")
# ruleid: wdr-rb-weak-cipher
OpenSSL::Cipher.new("des-ede3-cbc")
# ok: wdr-rb-weak-cipher
OpenSSL::Cipher.new("aes-256-gcm")

# ruleid: wdr-rb-insecure-random-secret
reset_token = rand(36**32).to_s(36)
# ok: wdr-rb-insecure-random-secret
api_token = SecureRandom.hex(32)
# ok: wdr-rb-insecure-random-secret
delay = rand(10)

# ruleid: wdr-rb-tls-verification-disabled
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
# ok: wdr-rb-tls-verification-disabled
http.verify_mode = OpenSSL::SSL::VERIFY_PEER

# ruleid: wdr-rb-jwt-unverified
JWT.decode(token, nil, false)
# ok: wdr-rb-jwt-unverified
JWT.decode(token, key, true, algorithm: "RS256")
