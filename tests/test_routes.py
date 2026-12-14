from hexforge_map.detect.routes import find_routes, route_group
from hexforge_map.walker import walk


def routes_of(root):
    return {(r.method, r.path): r for r in find_routes(list(walk(root)))}


def test_express_routes_and_inline_auth(make_repo):
    root = make_repo({"server.js": """
        const express = require("express");
        const app = express();
        app.get("/api/health", (req, res) => res.send("ok"));
        app.delete("/api/users/:id", requireAuth, (req, res) => res.end());
        app.post("/api/items", (req, res) => res.end());
    """})
    r = routes_of(root)
    assert r[("GET", "/api/health")].auth == "no"
    assert r[("DELETE", "/api/users/:id")].auth == "yes"
    assert r[("POST", "/api/items")].auth == "no"


def test_express_router_mount_prefix_and_auth(make_repo):
    root = make_repo({
        "src/server.js": """
            const express = require("express");
            const orders = require("./routes/orders");
            const app = express();
            app.use("/api/orders", requireAuth, orders);
        """,
        "src/routes/orders.js": """
            const router = require("express").Router();
            router.get("/", (req, res) => res.json([]));
            router.post("/:id/refund", (req, res) => res.end());
            module.exports = router;
        """,
    })
    r = routes_of(root)
    assert r[("GET", "/api/orders")].auth == "yes"
    assert r[("POST", "/api/orders/:id/refund")].auth == "yes"
    assert r[("POST", "/api/orders/:id/refund")].group == "/api/orders"


def test_mount_without_auth_stays_open(make_repo):
    root = make_repo({
        "app.js": 'const express = require("express");\nconst p = require("./products");\nconst app = express();\napp.use("/shop", p);\n',
        "products.js": 'const router = require("express").Router();\nrouter.put("/:id", (req, res) => res.end());\nmodule.exports = router;\n',
    })
    r = routes_of(root)
    assert r[("PUT", "/shop/:id")].auth == "no"


def test_flask_and_fastapi(make_repo):
    root = make_repo({
        "app.py": """
            from flask import Flask
            app = Flask(__name__)

            @app.route("/admin/export", methods=["POST"])
            def export():
                return "x"

            @app.get("/me")
            @login_required
            def me():
                return "me"
        """,
        "api.py": """
            from fastapi import APIRouter, Depends
            router = APIRouter(prefix="/v1/items")

            @router.get("/{item_id}")
            def read(item_id: int, user=Depends(get_current_user)):
                return {}
        """,
    })
    r = routes_of(root)
    assert r[("POST", "/admin/export")].auth == "no"
    assert r[("GET", "/me")].auth == "yes"
    assert ("GET", "/v1/items/:item_id") in r or ("GET", "/v1/items/{item_id}") in r


def test_next_app_router(make_repo):
    root = make_repo({
        "package.json": '{"dependencies": {"next": "14.0.0"}}',
        "app/api/posts/[id]/route.ts": "export async function DELETE(req) { return Response.json({}) }\n",
    })
    r = routes_of(root)
    assert ("DELETE", "/api/posts/:id") in r


def test_route_group():
    assert route_group("/api/users/:id") == "/api/users"
    assert route_group("/admin/export") == "/admin"
    assert route_group("/") == "/"
    assert route_group("/:slug") == "/"
