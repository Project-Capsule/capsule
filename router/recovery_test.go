package router

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRecoveryInterceptorsContainPanic(t *testing.T) {
	u := recoveryUnaryInterceptor()
	_, err := u(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/test/Svc/Unary"},
		func(context.Context, any) (any, error) { panic("boom unary") })
	if status.Code(err) != codes.Internal {
		t.Fatalf("unary panic error code = %v, want Internal (err=%v)", status.Code(err), err)
	}

	s := recoveryStreamInterceptor()
	err = s(nil, nil, &grpc.StreamServerInfo{FullMethod: "/test/Svc/Stream"},
		func(any, grpc.ServerStream) error { panic("boom stream") })
	if status.Code(err) != codes.Internal {
		t.Fatalf("stream panic error code = %v, want Internal (err=%v)", status.Code(err), err)
	}
}
