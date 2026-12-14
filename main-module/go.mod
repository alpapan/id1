module id1-main

go 1.25.0

replace github.com/qodex/id1 => ../

require (
	github.com/joho/godotenv v1.5.1
	github.com/qodex/id1 v0.0.0-00010101000000-000000000000
)

require (
	github.com/golang-jwt/jwt/v5 v5.2.1 // indirect
	github.com/gorilla/websocket v1.5.3 // indirect
	golang.org/x/oauth2 v0.28.0 // indirect
)
