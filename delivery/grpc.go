package delivery

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"auth/domain"
	pb "auth/genproto/auth"
	"auth/usecase"
)

type AuthUC interface {
	Register(ctx context.Context, login, password, nickname string) (*domain.User, *domain.TokenPair, error)
	Login(ctx context.Context, login, password string) (*domain.User, *domain.TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error
	RefreshTokens(ctx context.Context, refreshToken string) (*domain.TokenPair, error)
	RequestPasswordReset(ctx context.Context, login string) error
	ResetPassword(ctx context.Context, resetToken, newPassword string) error
	GetProfile(ctx context.Context, userID int64) (*domain.User, error)
	UpdateProfile(ctx context.Context, userID int64, login, nickname string) (*domain.User, error)
}

type server struct {
	pb.UnimplementedAuthServer
	logger *slog.Logger
	authUC AuthUC
}

func NewGRPCServer(logger *slog.Logger, authUC AuthUC) *server {
	return &server{
		logger: logger,
		authUC: authUC,
	}
}

func (s *server) Register(ctx context.Context, in *pb.RegisterRequest) (*pb.AuthResponse, error) {
	if in.GetLogin() == "" || in.GetPassword() == "" || in.GetNickname() == "" {
		return nil, s.fail("Register", usecase.ErrInvalidArgument)
	}

	user, tokens, err := s.authUC.Register(
		ctx, in.GetLogin(), in.GetPassword(), in.GetNickname(),
	)
	if err != nil {
		return nil, s.fail("Register", err)
	}

	return &pb.AuthResponse{
		User: &pb.UserProfile{
			Id:        int32(user.ID),
			Login:     user.Login,
			Nickname:  user.Nickname,
			CreatedAt: timestamppb.New(user.CreatedAt),
			UpdatedAt: timestamppb.New(user.UpdatedAt),
		},
		Tokens: &pb.TokenPair{
			AccessToken:             tokens.AccessToken,
			RefreshToken:            tokens.RefreshToken,
			AccessExpiresInSeconds:  int64(time.Until(tokens.AccessExpiresAt).Seconds()),
			RefreshExpiresInSeconds: int64(time.Until(tokens.RefreshExpiresAt).Seconds()),
		},
	}, nil
}

func (s *server) Login(ctx context.Context, in *pb.LoginRequest) (*pb.AuthResponse, error) {
	if in.GetLogin() == "" || in.GetPassword() == "" {
		return nil, s.fail("Login", usecase.ErrInvalidArgument)
	}

	user, tokens, err := s.authUC.Login(ctx, in.GetLogin(), in.GetPassword())
	if err != nil {
		return nil, s.fail("Login", err)
	}

	return &pb.AuthResponse{
		User: &pb.UserProfile{
			Id:        int32(user.ID),
			Login:     user.Login,
			Nickname:  user.Nickname,
			CreatedAt: timestamppb.New(user.CreatedAt),
			UpdatedAt: timestamppb.New(user.UpdatedAt),
		},
		Tokens: &pb.TokenPair{
			AccessToken:             tokens.AccessToken,
			RefreshToken:            tokens.RefreshToken,
			AccessExpiresInSeconds:  int64(time.Until(tokens.AccessExpiresAt).Seconds()),
			RefreshExpiresInSeconds: int64(time.Until(tokens.RefreshExpiresAt).Seconds()),
		},
	}, nil
}

func (s *server) Logout(ctx context.Context, in *pb.LogoutRequest) (*emptypb.Empty, error) {
	if in.GetRefreshToken() == "" {
		return nil, s.fail("Logout", usecase.ErrInvalidArgument)
	}

	if err := s.authUC.Logout(ctx, in.GetRefreshToken()); err != nil {
		return nil, s.fail("Logout", err)
	}

	return &emptypb.Empty{}, nil
}

func (s *server) RefreshTokens(ctx context.Context, in *pb.RefreshTokensRequest) (*pb.TokenPair, error) {
	if in.GetRefreshToken() == "" {
		return nil, s.fail("RefreshTokens", usecase.ErrInvalidArgument)
	}

	tokens, err := s.authUC.RefreshTokens(ctx, in.GetRefreshToken())
	if err != nil {
		return nil, s.fail("RefreshTokens", err)
	}

	return &pb.TokenPair{
		AccessToken:             tokens.AccessToken,
		RefreshToken:            tokens.RefreshToken,
		AccessExpiresInSeconds:  int64(time.Until(tokens.AccessExpiresAt).Seconds()),
		RefreshExpiresInSeconds: int64(time.Until(tokens.RefreshExpiresAt).Seconds()),
	}, nil
}

func (s *server) RequestPasswordReset(
	ctx context.Context, in *pb.RequestPasswordResetRequest,
) (*pb.RequestPasswordResetResponse, error) {
	if in.GetLogin() == "" {
		return nil, s.fail("RequestPasswordReset", usecase.ErrInvalidArgument)
	}
	if err := s.authUC.RequestPasswordReset(ctx, in.GetLogin()); err != nil {
		return nil, s.fail("RequestPasswordReset", err)
	}
	return &pb.RequestPasswordResetResponse{
		Message: "reset instruction generated",
	}, nil
}

func (s *server) ResetPassword(
	ctx context.Context, in *pb.ResetPasswordRequest,
) (*emptypb.Empty, error) {
	if in.GetResetToken() == "" || in.GetNewPassword() == "" {
		return nil, s.fail("ResetPassword", usecase.ErrInvalidArgument)
	}
	err := s.authUC.ResetPassword(ctx, in.GetResetToken(), in.GetNewPassword())
	if err != nil {
		return nil, s.fail("ResetPassword", err)
	}
	return &emptypb.Empty{}, nil
}

func (s *server) GetProfile(ctx context.Context, in *emptypb.Empty) (*pb.UserProfile, error) {
	userID, ok := userIDFromContext(ctx)
	if !ok {
		return nil, s.fail("GetProfile", usecase.ErrUnauthenticated)
	}

	user, err := s.authUC.GetProfile(ctx, userID)
	if err != nil {
		return nil, s.fail("GetProfile", err)
	}

	up := &pb.UserProfile{
		Id:        int32(user.ID),
		Login:     user.Login,
		Nickname:  user.Nickname,
		CreatedAt: timestamppb.New(user.CreatedAt),
		UpdatedAt: timestamppb.New(user.UpdatedAt),
	}
	return up, nil
}

func (s *server) UpdateProfile(ctx context.Context, in *pb.UpdateProfileRequest) (*pb.UserProfile, error) {
	userID, ok := userIDFromContext(ctx)
	if !ok {
		return nil, s.fail("UpdateProfile", usecase.ErrUnauthenticated)
	}

	user, err := s.authUC.UpdateProfile(ctx, userID, in.GetLogin(), in.GetNickname())
	if err != nil {
		return nil, s.fail("UpdateProfile", err)
	}

	up := &pb.UserProfile{
		Id:        int32(user.ID),
		Login:     user.Login,
		Nickname:  user.Nickname,
		CreatedAt: timestamppb.New(user.CreatedAt),
		UpdatedAt: timestamppb.New(user.UpdatedAt),
	}
	return up, nil
}

func toGRPCError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request deadline exceeded")
	case errors.Is(err, usecase.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, "invalid argument")
	case errors.Is(err, usecase.ErrUnauthenticated), errors.Is(err, usecase.ErrInvalidToken):
		return status.Error(codes.Unauthenticated, "unauthenticated")
	case errors.Is(err, usecase.ErrFailedPrecondition):
		return status.Error(codes.FailedPrecondition, "failed precondition")
	case errors.Is(err, domain.ErrNotFound):
		return status.Error(codes.NotFound, "not found")
	case errors.Is(err, domain.ErrAlreadyExists):
		return status.Error(codes.AlreadyExists, "already exists")
	default:
		return status.Error(codes.Internal, "internal server error")
	}
}

func (s *server) fail(operation string, err error) error {
	grpcErr := toGRPCError(err)
	code := status.Code(grpcErr)
	if code == codes.Internal {
		s.logger.Error("request failed", "operation", operation, "grpc_code", code.String(), "err", err)
	} else {
		s.logger.Warn("request rejected", "operation", operation, "grpc_code", code.String(), "err", err)
	}
	return grpcErr
}
