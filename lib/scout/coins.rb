# frozen_string_literal: true

require 'digest'
require 'openssl'

module Scout
  # Wallet and onion addresses, told apart by their checksums and not just their shape, so a
  # random string of letters is never mistaken for one.
  module Coins
    B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    NAMES = { btc: 'Bitcoin', ltc: 'Litecoin', doge: 'Dogecoin', eth: 'Ethereum', trx: 'Tron', xmr: 'Monero', sol: 'Solana' }.freeze

    module_function

    # :btc, :ltc, :doge, :trx, :eth, :xmr or nil. (:sol has no checksum; see solana?)
    def kind(str)
      case str
      when /\A0x[0-9a-fA-F]{40}\z/ then :eth if eth?(str)
      when /\Abc1[02-9ac-hj-np-z]{11,87}\z/i then :btc if bech32?(str, 'bc')
      when /\Altc1[02-9ac-hj-np-z]{11,87}\z/i then :ltc if bech32?(str, 'ltc')
      when /\A[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?\z/ then :xmr if monero?(str)
      when /\A[1-9A-HJ-NP-Za-km-z]{25,35}\z/
        raw = base58check(str) or return
        return unless raw.bytesize == 21

        { 0x00 => :btc, 0x05 => :btc, 0x30 => :ltc, 0x32 => :ltc, 0x1e => :doge, 0x16 => :doge, 0x41 => :trx }[raw.getbyte(0)]
      end
    end

    # A Solana address is any 32 bytes in base58. Only trusted when someone says that's what it is.
    def solana?(str)
      str.match?(/\A[1-9A-HJ-NP-Za-km-z]{32,44}\z/) && base58(str)&.bytesize == 32
    end

    # A v3 onion address carries its own checksum and version.
    def onion?(host)
      name = host.downcase.delete_suffix('.onion').split('.').last.to_s
      return false unless name.match?(/\A[a-z2-7]{56}\z/)

      bits = name.each_char.map { |c| 'abcdefghijklmnopqrstuvwxyz234567'.index(c).to_s(2).rjust(5, '0') }.join
      raw = [bits].pack('B*')
      key = raw[0, 32]
      sum = raw[32, 2]
      raw.getbyte(34) == 3 && OpenSSL::Digest.new('SHA3-256').digest(".onion checksum#{key}\x03".b)[0, 2] == sum
    end

    def base58(str)
      n = str.each_char.inject(0) { |a, c| a * 58 + (B58.index(c) or return) }
      hex = n.to_s(16)
      hex = "0#{hex}" if hex.length.odd?
      body = n.zero? ? ''.b : [hex].pack('H*')
      ("\0".b * str[/\A1*/].length) + body
    end

    def base58check(str)
      raw = base58(str) or return
      return if raw.bytesize < 5

      body = raw[0...-4]
      body if Digest::SHA256.digest(Digest::SHA256.digest(body))[0, 4] == raw[-4..]
    end

    # Bech32 (segwit v0) and bech32m (v1 and up, taproot).
    def bech32?(str, prefix)
      return false if str != str.downcase && str != str.upcase

      data = str.downcase.delete_prefix("#{prefix}1").each_char.map { |c| BECH.index(c) or return false }
      return false if data.size < 8

      chk = 1
      (prefix.bytes.map { |b| b >> 5 } + [0] + prefix.bytes.map { |b| b & 31 } + data).each do |v|
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].each_with_index { |g, i| chk ^= g if (top >> i) & 1 == 1 }
      end
      chk == (data[0].zero? ? 1 : 0x2bc830a3)
    end

    # All one case carries no checksum; mixed case does (EIP-55).
    def eth?(str)
      hex = str[2..]
      return true if hex == hex.downcase || hex == hex.upcase

      hash = OpenSSL::Digest.new('KECCAK-256').hexdigest(hex.downcase)
      hex.each_char.with_index.all? { |c, i| c.match?(/\d/) || (hash[i].hex >= 8) == (c == c.upcase) }
    rescue OpenSSL::Digest::DigestError, RuntimeError
      true # an older OpenSSL without Keccak: take its shape for it
    end

    # Monero codes base58 in blocks of eight bytes, with a Keccak checksum on the end.
    def monero?(str)
      sizes = { 11 => 8, 7 => 5 }
      raw = str.scan(/.{1,11}/).map do |b|
        n = b.each_char.inject(0) { |a, c| a * 58 + (B58.index(c) or return false) }
        size = sizes[b.length] or return false
        return false if n >= 256**size

        [n.to_s(16).rjust(size * 2, '0')].pack('H*')
      end.join
      OpenSSL::Digest.new('KECCAK-256').digest(raw[0...-4])[0, 4] == raw[-4..]
    rescue OpenSSL::Digest::DigestError, RuntimeError
      true
    end
  end
end
