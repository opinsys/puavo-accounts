# frozen_string_literal: true

require 'http'

class PuavoRestWrapper
  def initialize(domain, log)
    unless CONFIG['organisations'].include?(domain) then
      log.louderror("unknown or invalid organisation \"#{ domain }\"")
      raise OrgNotConfigured
    end

    host = CONFIG['puavo-rest']
    org = CONFIG['organisations'][domain]

    @domain   = domain
    @host     = host
    @password = org['password']
    @username = org['username']
  end

  def auth_request(username, password)
    HTTP.basic_auth(
      :user => username,
      :pass => password
    ).headers({
      'host' => @domain,
    })
  end

  def get(url, params={}, username=nil, password=nil)
    username ||= @username
    password ||= @password
    auth_request(username, password).get("#{@host}#{url}", :params => params)
  end

  def post(url, params, json)
    auth_request(@username, @password).post("#{@host}#{url}", :params => params,
                                                              :json   => json)
  end
end
