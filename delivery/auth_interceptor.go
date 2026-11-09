package delivery

import (
	"context"
	"strconv"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"auth/token"
)

type userIDContextKey struct{}

func AuthUnaryInterceptor(jwt *token.JWT) grpc.UnaryServerInterceptor {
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
			return nil, status.Error(codes.Unauthenticated, "missing authorization metadata")
		}

		values := md.Get("authorization")
		if len(values) != 1 {
			return nil, status.Error(codes.Unauthenticated, "missing authorization token")
		}

		parts := strings.SplitN(values[0], " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
			return nil, status.Error(codes.Unauthenticated, "invalid authorization header")
		}

		claims, err := jwt.ValidateAccessToken(parts[1])
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid access token")
		}

		userID, err := strconv.ParseInt(claims.Subject, 10, 64)
		if err != nil || userID <= 0 {
			return nil, status.Error(codes.Unauthenticated, "invalid access token")
		}

		ctx = context.WithValue(ctx, userIDContextKey{}, userID)

		return handler(ctx, req)
	}
}

func userIDFromContext(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(userIDContextKey{}).(int64)
	return id, ok
}
