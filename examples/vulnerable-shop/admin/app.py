import os
import subprocess

import redis
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.secret_key = "admin-panel-secret-key"
cache = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379"))


@app.route("/admin/reports")
def reports():
    name = request.args.get("name", "")
    return render_template_string("<h1>Report for " + name + "</h1>")


@app.route("/admin/import", methods=["POST"])
def import_config():
    config = yaml.load(request.data)
    cache.set("config", str(config))
    return "ok"


@app.route("/admin/backup", methods=["POST"])
def backup():
    target = request.form["target"]
    subprocess.run("tar czf /backups/" + target + ".tgz /data", shell=True)
    return "started"


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
