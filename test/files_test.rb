# frozen_string_literal: true

require_relative 'helper'

# What can be dropped on it.
class FilesTest < ScoutTest
  def hits(name, bytes) = Files.hits(Files.read(name, bytes)).map { |h| [h.type, h.value] }

  def test_text_however_it_was_saved
    text = 'hxxps://evil[.]example[.]com/x'
    [text, text.encode('UTF-16').b, "caf\xE9 #{text}".b, "\xEF\xBB\xBF#{text}".b].each { |t| assert_includes hits('a.txt', t), [:url, 'https://evil.example.com/x'] }
    assert_raises(ArgumentError) { Files.read('a', '') }
  end

  def test_a_program_is_only_hashed
    r = Files.read('evil.exe', "MZ\x90\x00 http://evil.example.com \x00\x01".b)
    assert_nil r.text
    assert_equal 'a Windows program', r.what
    assert_equal [:sha256, Digest::SHA256.hexdigest("MZ\x90\x00 http://evil.example.com \x00\x01".b)], r.prints[0]
  end

  def test_an_email_and_what_was_attached_to_it
    att = 'MZ fake'
    mail = <<~EML.gsub("\n", "\r\n")
      Received: from mx.phish.example.com (mx.phish.example.com [198.51.100.23])
      \tby mail.example.org; Thu, 24 Dec 2026 10:00:00 +0000
      From: =?UTF-8?B?#{['IT <it@phish.example.com>'].pack('m0')}?=
      Message-ID: <1.2@mx.phish.example.com>
      Content-Type: multipart/mixed; boundary="a.b"

      --a.b
      Content-Type: text/html
      Content-Transfer-Encoding: quoted-printable

      <a href=3D"https://login.phish.example.com/a?b=3D1&amp;c=
      =3D2">sign in</a>
      --a.b
      Content-Type: application/octet-stream; name="invoice.exe"
      Content-Transfer-Encoding: base64

      #{[att].pack('m')}
      --a.b--
    EML
    got = hits('x.eml', mail)
    [[:ipv4, '198.51.100.23'], [:email, 'it@phish.example.com'], [:email_message_id, '<1.2@mx.phish.example.com>'], [:url, 'https://login.phish.example.com/a?b=1&c=2'], [:sha256, Digest::SHA256.hexdigest(att)], [:file, 'invoice.exe']].each { |h| assert_includes got, h }
    assert_equal 'an email with 1 attachment', Files.read('x.eml', mail).what
  end

  def test_an_email_made_to_go_on_forever
    deep = 'x'
    20.times { |i| deep = "Content-Type: multipart/mixed; boundary=b#{i}\n\n--b#{i}\n#{deep}\n--b#{i}--\n" }
    assert Files.read('x.eml', "From: a\nReceived: b\n#{deep}")
  end

  def test_pieces_of_a_broken_name_are_not_names
    names = %w[ns1.longevilname.com evilname.com longevilname.com evil.com].map { |v| IOC::Hit.new(:domain, v, 0) }
    assert_equal %w[ns1.longevilname.com longevilname.com evil.com], Files.whole(names).map(&:value)
  end
end
