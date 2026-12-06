module github.com/xogtatech/artio-keyring/keyvault

go 1.26.11

require (
	github.com/jackc/pgx/v5 v5.11.0
	github.com/xogtatech/artio-keyring/core v0.0.0-00010101000000-000000000000
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/xogtatech/artio-keyring/core => ../core
