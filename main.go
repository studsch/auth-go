package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"auth/delivery"
	pb "auth/genproto/auth"
	"auth/repository"
	"auth/token"
	"auth/usecase"
)

const (
	psqlTimeout     = 10
	redisTimeout    = 5
	shutdownTimeout = 20
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	psqlCtx, psqlCancel := context.WithTimeout(
		context.Background(), psqlTimeout*time.Second,
	)
	defer psqlCancel()
	psqlURL := os.Getenv("POSTGRES_URL")
	psql, err := NewPsqlPool(psqlCtx, psqlURL)
	if err != nil {
		logger.Error("creating psql pool", "err", err)
		os.Exit(1)
	}
	defer psql.Close()

	redisCtx, redisCancel := context.WithTimeout(
		context.Background(), redisTimeout*time.Second,
	)
	defer redisCancel()
	redisDB, _ := strconv.Atoi(os.Getenv("REDIS_DB"))
	redisOptions := &RedisOptions{
		Addr:     os.Getenv("REDIS_ADDR"),
		Password: os.Getenv("REDIS_PASSWORD"),
		DB:       redisDB,
	}
	rdb, err := NewRedisClient(redisCtx, redisOptions)
	if err != nil {
		logger.Error("creating redis client", "err", err)
		os.Exit(1)
	}
	defer rdb.Close()

	address := fmt.Sprintf(":%s", os.Getenv("SERVER_PORT"))
	lis, err := net.Listen("tcp", address)
	if err != nil {
		logger.Error("creating listener", "err", err)
		os.Exit(1)
	}

	pgRepo := repository.NewPgRepo(psql)
	redisRepo := repository.NewRedisRepo(rdb)

	privatePEM, err := os.ReadFile("keys/private.pem")
	if err != nil {
		logger.Error("read private.pem", "err", err)
		os.Exit(1)
	}
	publicPEM, err := os.ReadFile("keys/public.pem")
	if err != nil {
		logger.Error("read public.pem", "err", err)
		os.Exit(1)
	}
	privateKey, err := token.ParseEd25519PrivateKeyPEM(privatePEM)
	if err != nil {
		logger.Error("parse private key", "err", err)
		os.Exit(1)
	}
	publicKey, err := token.ParseEd25519PublicKeyPEM(publicPEM)
	if err != nil {
		logger.Error("parse public key", "err", err)
		os.Exit(1)
	}
	raw := os.Getenv("ACCESS_TTL")
	accessTTL, err := time.ParseDuration(raw)
	if err != nil {
		logger.Error("invalid ACCESS_TTL", "err", err)
		os.Exit(1)
	}
	raw = os.Getenv("REFRESH_TTL")
	refreshTTL, err := time.ParseDuration(raw)
	if err != nil {
		logger.Error("invalid REFRESH_TTL", "err", err)
		os.Exit(1)
	}
	jwt, err := token.NewJWT(privateKey, publicKey, accessTTL, refreshTTL)
	if err != nil {
		logger.Error("creating JWT service", "err", err)
		os.Exit(1)
	}

	authUC := usecase.NewAuthUC(jwt, pgRepo, redisRepo)

	server := delivery.NewGRPCServer(logger, authUC)

	s := grpc.NewServer(
		grpc.UnaryInterceptor(delivery.AuthUnaryInterceptor(jwt, logger)),
	)
	pb.RegisterAuthServer(s, server)

	ctx, stop := signal.NotifyContext(
		context.Background(), syscall.SIGINT, syscall.SIGTERM,
	)
	defer stop()

	sErr := make(chan error, 1)
	go func() {
		logger.Info("gRPC server started", "addr", address)
		sErr <- s.Serve(lis)
	}()
	select {
	case err := <-sErr:
		if err != nil {
			logger.Error("server serve", "err", err)
			s.Stop()
		}
		return
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}
	done := make(chan struct{})
	go func() {
		s.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
		logger.Info("server stopped gracefully")
	case <-time.After(shutdownTimeout * time.Second):
		logger.Info("graceful shutdown timeout")
		s.Stop()
		<-done
	}

	logger.Info("THE END")
}
