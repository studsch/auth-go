package delivery

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"auth/domain"
	pb "auth/genproto/auth"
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
		s.logger.Error("missing params")
		return nil, status.Error(
			codes.InvalidArgument,
			"'login', 'password' and 'nickname' required",
		)
	}

	user, tokens, err := s.authUC.Register(
		ctx, in.GetLogin(), in.GetPassword(), in.GetNickname(),
	)
	if err != nil {
		s.logger.Error("register", "err", err)
		return nil, fmt.Errorf("register -> %w", err)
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
		s.logger.Error("missing params")
		return nil, status.Error(
			codes.InvalidArgument,
			"'login' and 'password' required",
		)
	}

	user, tokens, err := s.authUC.Login(ctx, in.GetLogin(), in.GetPassword())
	if err != nil {
		s.logger.Error("login", "err", err)
		return nil, fmt.Errorf("login -> %w", err)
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
		s.logger.Error("missing refresh token")
		return nil, status.Error(
			codes.InvalidArgument,
			"'refresh_token' required",
		)
	}

	if err := s.authUC.Logout(ctx, in.GetRefreshToken()); err != nil {
		s.logger.Error("logout", "err", err)
		return nil, fmt.Errorf("logout -> %w", err)
	}

	return &emptypb.Empty{}, nil
}

func (s *server) RefreshTokens(ctx context.Context, in *pb.RefreshTokensRequest) (*pb.TokenPair, error) {
	if in.GetRefreshToken() == "" {
		s.logger.Error("missing refresh token")
		return nil, status.Error(
			codes.InvalidArgument,
			"'refresh_token' required",
		)
	}

	tokens, err := s.authUC.RefreshTokens(ctx, in.GetRefreshToken())
	if err != nil {
		s.logger.Error("refresh tokens", "err", err)
		return nil, fmt.Errorf("refresh tokens -> %w", err)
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
		s.logger.Error("missing login")
		return nil, status.Error(
			codes.InvalidArgument,
			"'login' required",
		)
	}
	if err := s.authUC.RequestPasswordReset(ctx, in.GetLogin()); err != nil {
		s.logger.Error("reset password request", "err", err)
		return nil, fmt.Errorf("reset password request -> %w", err)
	}
	return &pb.RequestPasswordResetResponse{
		Message: "reset instruction generated",
	}, nil
}

func (s *server) ResetPassword(
	ctx context.Context, in *pb.ResetPasswordRequest,
) (*emptypb.Empty, error) {
	if in.GetResetToken() == "" || in.GetNewPassword() == "" {
		s.logger.Error("missing params")
		return nil, status.Error(
			codes.InvalidArgument,
			"'reset_token' and 'new_password' required",
		)
	}
	err := s.authUC.ResetPassword(ctx, in.GetResetToken(), in.GetNewPassword())
	if err != nil {
		s.logger.Error("reset password", "err", err)
		return nil, fmt.Errorf("reset password -> %w", err)
	}
	return &emptypb.Empty{}, nil
}

func (s *server) GetProfile(ctx context.Context, in *emptypb.Empty) (*pb.UserProfile, error) {
	userID, ok := userIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}

	user, err := s.authUC.GetProfile(ctx, userID)
	if err != nil {
		s.logger.Error("get profile", "err", err)
		return nil, fmt.Errorf("get profile -> %w", err)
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
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}

	user, err := s.authUC.UpdateProfile(ctx, userID, in.GetLogin(), in.GetNickname())
	if err != nil {
		s.logger.Error("update profile", "err", err)
		return nil, fmt.Errorf("update profile -> %w", err)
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
