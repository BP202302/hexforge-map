from hexforge_map.detect.routes import find_routes
from hexforge_map.walker import walk


def routes_of(root):
    return {(r.method, r.path): r for r in find_routes(list(walk(root)))}


def test_gin_groups_and_middleware(make_repo):
    root = make_repo({"main.go": """
        package main

        import "github.com/gin-gonic/gin"

        func main() {
            r := gin.Default()
            r.GET("/health", health)
            api := r.Group("/api/v1")
            api.POST("/login", login)
            admin := api.Group("/admin", AuthRequired())
            admin.DELETE("/users/:id", deleteUser)
            me := api.Group("/me")
            me.Use(JWTAuthMiddleware())
            me.GET("/orders", orders)
            r.Run()
        }
    """})
    r = routes_of(root)
    assert r[("GET", "/health")].auth == "no"
    assert r[("POST", "/api/v1/login")].auth == "no"
    assert r[("DELETE", "/api/v1/admin/users/:id")].auth == "yes"
    assert r[("GET", "/api/v1/me/orders")].auth == "yes"
    assert r[("GET", "/health")].framework == "Gin"


def test_chi_route_blocks_and_net_http(make_repo):
    root = make_repo({
        "router.go": """
            package api

            import "github.com/go-chi/chi/v5"

            func Routes() chi.Router {
                r := chi.NewRouter()
                r.Get("/public", pub)
                r.Route("/admin", func(r chi.Router) {
                    r.Use(RequireAuth)
                    r.Post("/reset", reset)
                })
                return r
            }
        """,
        "std.go": """
            package main

            import "net/http"

            func main() {
                mux := http.NewServeMux()
                mux.HandleFunc("GET /items/{id}", getItem)
                mux.Handle("/private", requireAuth(http.HandlerFunc(priv)))
            }
        """,
    })
    r = routes_of(root)
    assert r[("GET", "/public")].auth == "no"
    assert r[("POST", "/admin/reset")].auth == "yes"
    assert r[("GET", "/items/{id}")].auth == "no"
    assert r[("ANY", "/private")].auth == "yes"


def test_spring_controllers_and_security_config(make_repo):
    root = make_repo({
        "src/main/java/shop/UserController.java": """
            package shop;

            @RestController
            @RequestMapping("/api/users")
            public class UserController {
                @GetMapping("/{id}")
                public User get(@PathVariable Long id) { return null; }

                @PreAuthorize("hasRole('ADMIN')")
                @DeleteMapping("/{id}")
                public void delete(@PathVariable Long id) {}

                @RequestMapping(value = "/search", method = RequestMethod.POST)
                public List<User> search() { return null; }
            }
        """,
        "src/main/java/shop/PublicController.java": """
            package shop;

            @RestController
            public class PublicController {
                @GetMapping("/public/ping")
                public String ping() { return "ok"; }
            }
        """,
        "src/main/java/shop/SecurityConfig.java": """
            package shop;

            @Configuration
            public class SecurityConfig {
                @Bean
                SecurityFilterChain chain(HttpSecurity http) throws Exception {
                    http.authorizeHttpRequests(a -> a
                        .requestMatchers("/public/**").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/users/*").permitAll()
                        .anyRequest().authenticated());
                    return http.build();
                }
            }
        """,
    })
    r = routes_of(root)
    assert r[("GET", "/api/users/{id}")].auth == "no"
    assert r[("DELETE", "/api/users/{id}")].auth == "yes"
    assert r[("POST", "/api/users/search")].auth == "yes"
    assert "anyRequest" in r[("POST", "/api/users/search")].auth_evidence
    assert r[("GET", "/public/ping")].auth == "no"


def test_laravel_groups_resources_and_controllers(make_repo):
    root = make_repo({
        "routes/api.php": """
            <?php
            use Illuminate\\Support\\Facades\\Route;

            Route::post('/login', [AuthController::class, 'login']);
            Route::middleware('auth:sanctum')->group(function () {
                Route::get('/me', [UserController::class, 'me']);
                Route::apiResource('posts', PostController::class)->only(['index', 'destroy']);
            });
            Route::get('/reports', [ReportController::class, 'index']);
            Route::delete('/cache', [AdminController::class, 'flush'])->middleware('can:admin');
        """,
        "routes/web.php": """
            <?php
            Route::prefix('admin')->group(function () {
                Route::get('/dashboard', 'DashboardController@index');
            });
        """,
        "app/Http/Controllers/ReportController.php": """
            <?php
            class ReportController extends Controller {
                public function __construct() { $this->middleware('auth'); }
            }
        """,
    })
    r = routes_of(root)
    assert r[("POST", "/api/login")].auth == "no"
    assert r[("GET", "/api/me")].auth == "yes"
    assert r[("GET", "/api/posts")].auth == "yes"
    assert r[("DELETE", "/api/posts/{id}")].auth == "yes"
    assert ("POST", "/api/posts") not in r
    assert r[("GET", "/api/reports")].auth == "yes"
    assert r[("DELETE", "/api/cache")].auth == "yes"
    assert r[("GET", "/admin/dashboard")].auth == "no"


def test_rails_routes_and_before_action(make_repo):
    root = make_repo({
        "config/routes.rb": """
            Rails.application.routes.draw do
              root "pages#home"
              resources :posts, only: [:index, :show, :destroy] do
                resources :comments, only: [:create]
                member do
                  post :publish
                end
              end
              namespace :admin do
                resources :users, only: [:index]
              end
              post "/login", to: "sessions#create"
            end
        """,
        "app/controllers/application_controller.rb": """
            class ApplicationController < ActionController::Base
              before_action :authenticate_user!
            end
        """,
        "app/controllers/pages_controller.rb": """
            class PagesController < ApplicationController
              skip_before_action :authenticate_user!, only: [:home]
            end
        """,
        "app/controllers/posts_controller.rb": """
            class PostsController < ApplicationController
              skip_before_action :authenticate_user!, only: [:index, :show]
            end
        """,
        "app/controllers/sessions_controller.rb": """
            class SessionsController < ApplicationController
              skip_before_action :authenticate_user!
            end
        """,
        "app/controllers/comments_controller.rb": "class CommentsController < ApplicationController\\nend\\n",
        "app/controllers/admin/users_controller.rb": "class Admin::UsersController < ApplicationController\\nend\\n",
    })
    r = routes_of(root)
    assert r[("GET", "/")].auth == "no"
    assert r[("GET", "/posts")].auth == "no"
    assert r[("DELETE", "/posts/:id")].auth == "yes"
    assert r[("POST", "/posts/:post_id/comments")].auth == "yes"
    assert r[("POST", "/posts/:id/publish")].auth == "yes"
    assert r[("GET", "/admin/users")].auth == "yes"
    assert r[("POST", "/login")].auth == "no"
