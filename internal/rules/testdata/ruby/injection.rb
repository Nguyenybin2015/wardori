class UsersController < ApplicationController
  def index
    # ruleid: wdr-rb-sql-injection
    User.where("name = '#{params[:name]}'")
    # ruleid: wdr-rb-sql-injection
    User.order("created_at " + params[:dir])
    # ruleid: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT * FROM users WHERE id = #{params[:id]}")
    # ok: wdr-rb-sql-injection
    User.where(name: params[:name])
    # ok: wdr-rb-sql-injection
    User.where("name = ?", params[:name])
    # ok: wdr-rb-sql-injection
    User.where("id = #{params[:id].to_i}")
    sort = params[:sort]
    return head(:bad_request) unless COLUMNS.include?(sort)
    # ok: wdr-rb-sql-injection
    User.order("#{sort} ASC")
  end

  def ping
    # ruleid: wdr-rb-command-injection
    system("ping -c 1 #{params[:host]}")
    # ruleid: wdr-rb-command-injection
    `ping -c 1 #{params[:host]}`
    # ok: wdr-rb-command-injection
    system("ping", "-c", "1", params[:host])
    # ok: wdr-rb-command-injection
    system("ping -c 1 #{Shellwords.escape(params[:host])}")
  end

  def download
    # ruleid: wdr-rb-path-traversal
    send_file("/data/" + params[:file])
    # ruleid: wdr-rb-path-traversal
    File.read(Rails.root.join("files", params[:file]))
    # ok: wdr-rb-path-traversal
    send_file("/data/" + File.basename(params[:file]))
    path = File.expand_path(params[:file], "/data")
    raise "bad path" unless path.start_with?("/data/")
    # ok: wdr-rb-path-traversal
    send_file(path)
  end

  def fetch
    # ruleid: wdr-rb-ssrf
    HTTParty.get(params[:url])
    # ruleid: wdr-rb-ssrf
    Net::HTTP.get(URI("https://#{params[:host]}/status"))
    # ok: wdr-rb-ssrf
    HTTParty.get("https://api.example.com/users/#{params[:id]}")
  end

  def show
    # ruleid: wdr-rb-xss-html-safe
    @title = params[:title].html_safe
    # ruleid: wdr-rb-xss-html-safe
    render html: "<b>#{params[:q]}</b>".html_safe
    # ok: wdr-rb-xss-html-safe
    @safe = sanitize(params[:title]).html_safe
    # ok: wdr-rb-xss-html-safe
    @plain = params[:title]
  end

  def go
    # ruleid: wdr-rb-open-redirect
    redirect_to params[:next]
    # ok: wdr-rb-open-redirect
    redirect_to user_path(params[:id])
    # ok: wdr-rb-open-redirect
    redirect_to "/users/#{params[:id]}"
    # ok: wdr-rb-open-redirect
    redirect_to(url_from(params[:next]) || root_path)
    # ok: wdr-rb-open-redirect
    redirect_to action: :show, id: params[:id]
  end

  def load
    # ruleid: wdr-rb-unsafe-deserialization
    Marshal.load(Base64.decode64(cookies[:cart]))
    # ruleid: wdr-rb-unsafe-deserialization
    YAML.unsafe_load(params[:doc])
    # ok: wdr-rb-unsafe-deserialization
    YAML.safe_load(params[:doc])
    # ok: wdr-rb-unsafe-deserialization
    JSON.parse(params[:doc])
  end

  def run
    # ruleid: wdr-rb-code-injection
    eval(params[:code])
    # ruleid: wdr-rb-code-injection
    params[:type].constantize.new
    # ruleid: wdr-rb-code-injection
    current_user.send(params[:method])
    # ok: wdr-rb-code-injection
    current_user.send(:rename, params[:name])
    # ok: wdr-rb-code-injection
    TYPES[params[:type]].new
    # ruleid: wdr-rb-template-injection
    render inline: "<p>#{params[:t]}</p>"
    # ok: wdr-rb-template-injection
    render inline: "<p><%= t %></p>", locals: { t: params[:t] }
  end
end

class PostsController < ApplicationController
  def index
    query = "title = '#{params[:q]}'"
    # ruleid: wdr-rb-sql-injection
    Post.where(query)
    post = Post.find(params[:id])
    # ok: wdr-rb-path-traversal
    send_file(post.path)
    # ok: wdr-rb-open-redirect
    redirect_to post.url
  end
end

class ColumnsController < ApplicationController
  def index
    ids = params[:ids]
    marks = (["?"] * ids.size).join(",")
    # ok: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT * FROM t WHERE id IN (#{marks})")
    cols = params[:cols].split(",")
    # ruleid: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT #{cols.join(',')} FROM t")
    return head(400) unless cols.all? { |c| COLUMNS.include?(c) }
    # ok: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT #{cols.join(',')} FROM t")
    more = params[:more].split(",")
    raise "unknown column" if (more - COLUMNS).any?
    # ok: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT #{more.join(',')} FROM t")
    sort = params[:sort]
    return head(400) unless sort.present? && COLUMNS.include?(sort)
    # ok: wdr-rb-sql-injection
    ActiveRecord::Base.connection.execute("SELECT * FROM t ORDER BY #{sort}")
  end
end
