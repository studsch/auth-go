package delivery

import (
	"context"
	"log/slog"
	"strconv"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"auth/token"
	"auth/usecase"
)

type userIDContextKey struct{}

func AuthUnaryInterceptor(jwt *token.JWT, logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context, req any,
		info *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
	) (any, error) {
		switch info.FullMethod {
		case "/auth.Auth/Register",
			"/auth.Auth/Login",
			"/auth.Auth/Logout",
			"/auth.Auth/RefreshTokens",
			"/auth.Auth/RequestPasswordReset",
			"/auth.Auth/ResetPassword":
			return handler(ctx, req)
		}

		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, rejectUnauthentcated(logger, info.FullMethod)
		}

		values := md.Get("authorization")
		if len(values) != 1 {
			return nil, rejectUnauthentcated(logger, info.FullMethod)
		}

		parts := strings.SplitN(values[0], " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
			return nil, rejectUnauthentcated(logger, info.FullMethod)
		}

		claims, err := jwt.ValidateAccessToken(parts[1])
		if err != nil {
			return nil, rejectUnauthentcated(logger, info.FullMethod)
		}

		userID, err := strconv.ParseInt(claims.Subject, 10, 64)
		if err != nil || userID <= 0 {
			return nil, rejectUnauthentcated(logger, info.FullMethod)
		}

		ctx = context.WithValue(ctx, userIDContextKey{}, userID)

		return handler(ctx, req)
	}
}

func rejectUnauthentcated(logger *slog.Logger, method string) error {
	logger.Warn("request rejected", "operation", method, "grpc_code", codes.Unauthenticated.String())
	return toGRPCError(usecase.ErrUnauthenticated)
}

func userIDFromContext(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(userIDContextKey{}).(int64)
	return id, ok
}
