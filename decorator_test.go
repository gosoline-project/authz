package authz_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gosoline-project/authz"
	"github.com/gosoline-project/authz/mocks"
	"github.com/stretchr/testify/mock"
)

type testInput struct {
	ID string
}

func (input testInput) AuthorizationResource() authz.Resource {
	return authz.Resource{Type: "campaign", ID: input.ID}
}

type testItem struct {
	ID string
}

type testCollection struct {
	Results []testItem
}

func (collection testCollection) AuthorizationResources() []authz.Resource {
	resources := make([]authz.Resource, 0, len(collection.Results))
	for _, item := range collection.Results {
		resources = append(resources, authz.Resource{Type: "campaign", ID: item.ID})
	}

	return resources
}

type evaluatorFunc func(context.Context, authz.Subject, []authz.Check) ([]authz.Decision, error)

func (f evaluatorFunc) CheckBulk(ctx context.Context, subject authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
	return f(ctx, subject, checks)
}

func withTestSubject() context.Context {
	return authz.WithSubject(context.Background(), authz.Subject{Type: "user", ID: "42"})
}

type listRequest struct {
	AccountID string
}

func (input listRequest) AuthorizationResource() authz.Resource {
	return authz.Resource{Type: "account", ID: input.AccountID}
}

type testIDInput struct {
	ID string
}

func (input testIDInput) GetId() string {
	return input.ID
}

func TestListPolicyChecksParentBeforeNext(t *testing.T) {
	t.Parallel()

	expectedResource := authz.Resource{Type: "account", ID: "parent"}
	var events []string
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
			events = append(events, "check")
			if len(checks) != 1 {
				t.Fatalf("evaluator received %d checks, want 1", len(checks))
			}
			if checks[0] != (authz.Check{Resource: expectedResource, Permission: "list"}) {
				t.Fatalf("evaluator received check %+v", checks[0])
			}

			return []authz.Decision{{Allowed: false}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	operation := authz.Decorate(
		authorizer,
		authz.ListPolicy[listRequest, []string]("list"),
		func(context.Context, *listRequest) ([]string, error) {
			events = append(events, "next")

			return []string{"item"}, nil
		},
	)

	_, err = operation(withTestSubject(), &listRequest{AccountID: "parent"})
	var deniedError *authz.DeniedError
	if !errors.As(err, &deniedError) {
		t.Fatalf("operation error %v is not a DeniedError", err)
	}
	if deniedError.Phase != "before" || deniedError.Check.Resource != expectedResource || deniedError.Check.Permission != "list" {
		t.Fatalf("DeniedError is %+v", deniedError)
	}
	if !reflect.DeepEqual(events, []string{"check"}) {
		t.Fatalf("execution order is %v, want parent check before next", events)
	}
}

func TestListPolicyRejectsNilInput(t *testing.T) {
	t.Parallel()

	evaluatorCalled := false
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			evaluatorCalled = true

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	nextCalled := false
	operation := authz.Decorate(
		authorizer,
		authz.ListPolicy[listRequest, []string]("list"),
		func(context.Context, *listRequest) ([]string, error) {
			nextCalled = true

			return nil, nil
		},
	)

	_, err = operation(withTestSubject(), nil)
	if err == nil || !strings.Contains(err.Error(), "authorization resource policy input is nil") {
		t.Fatalf("operation error %v does not report nil list input", err)
	}
	if evaluatorCalled || nextCalled {
		t.Fatalf("operation continued after nil input: evaluator=%v, next=%v", evaluatorCalled, nextCalled)
	}
}

func TestListPolicyFilterModeDoesNotFilterItems(t *testing.T) {
	t.Parallel()

	evaluatorCalls := 0
	expectedResource := authz.Resource{Type: "account", ID: "parent"}
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
			evaluatorCalls++
			if len(checks) != 1 || checks[0] != (authz.Check{Resource: expectedResource, Permission: "list"}) {
				t.Fatalf("evaluator received checks %+v, want one parent list check", checks)
			}

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.WithMode(authz.Filter),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	expectedOutput := []string{"visible item", "item without a separate check"}
	operation := authz.Decorate(
		authorizer,
		authz.ListPolicy[listRequest, []string]("list"),
		func(context.Context, *listRequest) ([]string, error) {
			return append([]string(nil), expectedOutput...), nil
		},
	)

	output, err := operation(withTestSubject(), &listRequest{AccountID: "parent"})
	if err != nil {
		t.Fatalf("filter mode list operation returned an error: %v", err)
	}
	if !reflect.DeepEqual(output, expectedOutput) {
		t.Fatalf("filter mode returned %v, want unchanged output %v", output, expectedOutput)
	}
	if evaluatorCalls != 1 {
		t.Fatalf("evaluator received %d calls, want one parent check and no item checks", evaluatorCalls)
	}
}

func TestIDPolicyChecksPointIDBeforeNext(t *testing.T) {
	t.Parallel()

	expectedCheck := authz.Check{
		Resource:   authz.Resource{Type: "experiment", ID: "experiment-123"},
		Permission: "write",
	}
	evaluatorCalls := 0
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
			evaluatorCalls++
			if len(checks) != 1 || checks[0] != expectedCheck {
				t.Fatalf("evaluator received checks %+v, want one point-ID check %+v", checks, expectedCheck)
			}

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	nextCalled := false
	operation := authz.Decorate(
		authorizer,
		authz.IDPolicy[testIDInput, []string]("experiment", "write"),
		func(context.Context, *testIDInput) ([]string, error) {
			nextCalled = true

			return []string{"updated"}, nil
		},
	)

	output, err := operation(withTestSubject(), &testIDInput{ID: "experiment-123"})
	if err != nil {
		t.Fatalf("point ID operation returned an error: %v", err)
	}
	if !nextCalled || evaluatorCalls != 1 {
		t.Fatalf("operation calls: evaluator=%d, next=%v; want one check then next", evaluatorCalls, nextCalled)
	}
	if !reflect.DeepEqual(output, []string{"updated"}) {
		t.Fatalf("operation returned %v, want updated result", output)
	}
}

func TestIDPolicyRejectsNilInput(t *testing.T) {
	t.Parallel()

	evaluatorCalled := false
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			evaluatorCalled = true

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	nextCalled := false
	operation := authz.Decorate(
		authorizer,
		authz.IDPolicy[testIDInput, []string]("experiment", "write"),
		func(context.Context, *testIDInput) ([]string, error) {
			nextCalled = true

			return nil, nil
		},
	)

	_, err = operation(withTestSubject(), nil)
	if err == nil || !strings.Contains(err.Error(), "authorization ID policy input is nil") {
		t.Fatalf("operation error %v does not report nil ID input", err)
	}
	if evaluatorCalled || nextCalled {
		t.Fatalf("operation continued after nil input: evaluator=%v, next=%v", evaluatorCalled, nextCalled)
	}
}

func TestSubjectFromContext(t *testing.T) {
	t.Parallel()

	expected := authz.Subject{Type: "user", ID: "42"}
	actual, err := authz.SubjectFromContext(authz.WithSubject(context.Background(), expected))
	if err != nil {
		t.Fatalf("SubjectFromContext returned an error: %v", err)
	}
	if actual != expected {
		t.Fatalf("SubjectFromContext returned %+v, want %+v", actual, expected)
	}

	if _, err = authz.SubjectFromContext(context.Background()); err == nil {
		t.Fatal("SubjectFromContext returned no error for a context without a subject")
	}
}

func TestShadowModeObservesDeniedChecksAndRunsOperation(t *testing.T) {
	t.Parallel()

	var observations []authz.Observation
	evaluator := evaluatorFunc(func(_ context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
		if len(checks) != 1 {
			t.Fatalf("evaluator received %d checks, want 1", len(checks))
		}

		return []authz.Decision{{Allowed: false}}, nil
	})
	authorizer, err := authz.NewAuthorization(
		evaluator,
		authz.WithMode(authz.Shadow),
		authz.WithObserver(authz.ObserverFunc(func(_ context.Context, observation authz.Observation) {
			observations = append(observations, observation)
		})),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	called := false
	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(_ context.Context, input *testInput) (string, error) {
			called = true

			return "campaign " + input.ID, nil
		},
	)

	output, err := operation(withTestSubject(), &testInput{ID: "13"})
	if err != nil {
		t.Fatalf("shadow operation returned an error: %v", err)
	}
	if output != "campaign 13" {
		t.Fatalf("shadow operation returned %q, want %q", output, "campaign 13")
	}
	if !called {
		t.Fatal("shadow operation did not call the underlying operation")
	}
	if len(observations) != 1 {
		t.Fatalf("observer received %d observations, want 1", len(observations))
	}
	if observations[0].Phase != "before" {
		t.Fatalf("observation phase is %q, want before", observations[0].Phase)
	}
	if len(observations[0].Decisions) != 1 || observations[0].Decisions[0].Allowed {
		t.Fatalf("observer received unexpected decisions: %+v", observations[0].Decisions)
	}
}

func TestEnforceModeReturnsDeniedErrorAndSkipsOperation(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			return []authz.Decision{{Allowed: false}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	called := false
	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) {
			called = true

			return "unexpected", nil
		},
	)

	_, err = operation(withTestSubject(), &testInput{ID: "13"})
	if err == nil {
		t.Fatal("enforce operation returned no error for a denied check")
	}
	if called {
		t.Fatal("enforce operation called the underlying operation after denial")
	}

	var deniedError *authz.DeniedError
	if !errors.As(err, &deniedError) {
		t.Fatalf("error %v is not a DeniedError", err)
	}
	if deniedError.Phase != "before" {
		t.Fatalf("DeniedError phase is %q, want before", deniedError.Phase)
	}
	if deniedError.Check.Permission != "read" || deniedError.Check.Resource.ID != "13" {
		t.Fatalf("DeniedError check is %+v", deniedError.Check)
	}
}

func TestFilterModeRemovesDeniedAndFailedCollectionItems(t *testing.T) {
	t.Parallel()

	evaluator := mocks.NewEvaluator(t)
	subject := authz.Subject{Type: "user", ID: "42"}
	mock.InOrder(
		evaluator.EXPECT().CheckBulk(mock.Anything, subject, []authz.Check{
			{Resource: authz.Resource{Type: "campaign", ID: "10"}, Permission: "list"},
		}).Return([]authz.Decision{{Allowed: true}}, nil).Once(),
		evaluator.EXPECT().CheckBulk(mock.Anything, subject, []authz.Check{
			{Resource: authz.Resource{Type: "campaign", ID: "1"}, Permission: "read"},
			{Resource: authz.Resource{Type: "campaign", ID: "2"}, Permission: "read"},
			{Resource: authz.Resource{Type: "campaign", ID: "3"}, Permission: "read"},
		}).Return([]authz.Decision{
			{Allowed: true},
			{Allowed: false},
			{Err: errors.New("item decision unavailable")},
		}, nil).Once(),
	)
	authorizer, err := authz.NewAuthorization(evaluator, authz.WithMode(authz.Filter))
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	operation := authz.Decorate(
		authorizer,
		authz.BulkResourcePolicy[testInput, testCollection]("list", "read"),
		func(context.Context, *testInput) (testCollection, error) {
			return testCollection{Results: []testItem{{ID: "1"}, {ID: "2"}, {ID: "3"}}}, nil
		},
	)

	output, err := operation(withTestSubject(), &testInput{ID: "10"})
	if err != nil {
		t.Fatalf("filter operation returned an error: %v", err)
	}
	if expected := (testCollection{Results: []testItem{{ID: "1"}}}); !reflect.DeepEqual(output, expected) {
		t.Fatalf("filter operation returned %+v, want %+v", output, expected)
	}
}

func TestFilterModeStillEnforcesDeniedBeforeChecks(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			return []authz.Decision{{Allowed: false}}, nil
		}),
		authz.WithMode(authz.Filter),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	called := false
	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) {
			called = true

			return "unexpected", nil
		},
	)

	_, err = operation(withTestSubject(), &testInput{ID: "13"})
	if err == nil {
		t.Fatal("filter operation returned no error for a denied before check")
	}
	if called {
		t.Fatal("filter operation called the underlying operation after denial")
	}
	var deniedError *authz.DeniedError
	if !errors.As(err, &deniedError) {
		t.Fatalf("error %v is not a DeniedError", err)
	}
}

func TestEnforceModePropagatesEvaluatorErrors(t *testing.T) {
	t.Parallel()

	evaluatorError := errors.New("authorization service unavailable")
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			return nil, evaluatorError
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	called := false
	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) {
			called = true

			return "unexpected", nil
		},
	)

	_, err = operation(withTestSubject(), &testInput{ID: "13"})
	if !errors.Is(err, evaluatorError) {
		t.Fatalf("error %v does not wrap evaluator error", err)
	}
	if called {
		t.Fatal("operation ran after evaluator failure")
	}
}

func TestEnforceModeRejectsDecisionCountMismatch(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			return nil, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) {
			return "unexpected", nil
		},
	)

	_, err = operation(withTestSubject(), &testInput{ID: "13"})
	if err == nil || !strings.Contains(err.Error(), "returned 0 decisions for 1 checks") {
		t.Fatalf("unexpected decision mismatch error: %v", err)
	}
}

func TestMissingSubjectPreventsEnforcedOperation(t *testing.T) {
	t.Parallel()

	evaluatorCalled := false
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			evaluatorCalled = true

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	operation := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) {
			return "unexpected", nil
		},
	)

	_, err = operation(context.Background(), &testInput{ID: "13"})
	if err == nil || !strings.Contains(err.Error(), "resolve authorization subject") {
		t.Fatalf("unexpected missing subject error: %v", err)
	}
	if evaluatorCalled {
		t.Fatal("evaluator ran without a subject")
	}
}

func TestObserverReceivesBeforeAndAfterObservations(t *testing.T) {
	t.Parallel()

	var phases []string
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(_ context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
			decisions := make([]authz.Decision, len(checks))
			for index := range decisions {
				decisions[index] = authz.Decision{Allowed: true}
			}

			return decisions, nil
		}),
		authz.WithObserver(authz.ObserverFunc(func(_ context.Context, observation authz.Observation) {
			phases = append(phases, observation.Phase)
		})),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	policy := authz.Policy[testInput, string]{
		Before: func(_ context.Context, input *testInput) ([]authz.Check, error) {
			return []authz.Check{{Resource: input.AuthorizationResource(), Permission: "read"}}, nil
		},
		After: func(_ context.Context, _ *testInput, _ *string) ([]authz.Check, error) {
			return []authz.Check{{Resource: authz.Resource{Type: "campaign", ID: "13"}, Permission: "view"}}, nil
		},
	}

	operation := authz.Decorate(
		authorizer,
		policy,
		func(context.Context, *testInput) (string, error) { return "ok", nil },
	)
	if _, err = operation(withTestSubject(), &testInput{ID: "12"}); err != nil {
		t.Fatalf("operation returned an error: %v", err)
	}
	if !reflect.DeepEqual(phases, []string{"before", "after"}) {
		t.Fatalf("observer phases are %v, want [before after]", phases)
	}
}

func TestNewAuthorizationValidatesConfiguration(t *testing.T) {
	t.Parallel()

	evaluator := evaluatorFunc(func(_ context.Context, _ authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
		return nil, nil
	})

	tests := []struct {
		name    string
		options []authz.Option
		want    string
	}{
		{name: "nil option", options: []authz.Option{nil}, want: "option is nil"},
		{name: "invalid mode", options: []authz.Option{authz.WithMode(authz.Mode(99))}, want: "unsupported authorization mode"},
		{name: "nil subject resolver", options: []authz.Option{authz.WithSubjectResolver(nil)}, want: "subject resolver is required"},
		{name: "nil observer", options: []authz.Option{authz.WithObserver(nil)}, want: "observer is required"},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, err := authz.NewAuthorization(evaluator, test.options...)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("NewAuthorization returned %v, want error containing %q", err, test.want)
			}
		})
	}

	if _, err := authz.NewAuthorization(nil); err == nil || !strings.Contains(err.Error(), "evaluator is required") {
		t.Fatalf("NewAuthorization(nil) returned %v", err)
	}
}

func TestDecorateWithOptionsUsesConfiguredSubjectResolver(t *testing.T) {
	t.Parallel()

	expectedSubject := authz.Subject{Type: "service", ID: "billing"}
	var actualSubject authz.Subject
	authorizer, err := authz.DecorateWithOptions(
		evaluatorFunc(func(_ context.Context, subject authz.Subject, _ []authz.Check) ([]authz.Decision, error) {
			actualSubject = subject

			return []authz.Decision{{Allowed: true}}, nil
		}),
		authz.ResourcePolicy[testInput, string]("read"),
		func(context.Context, *testInput) (string, error) { return "ok", nil },
		authz.WithSubjectResolver(func(context.Context) (authz.Subject, error) {
			return expectedSubject, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("DecorateWithOptions returned an error: %v", err)
	}

	if _, err = authorizer(withTestSubject(), &testInput{ID: "13"}); err != nil {
		t.Fatalf("decorated operation returned an error: %v", err)
	}
	if actualSubject != expectedSubject {
		t.Fatalf("evaluator received subject %+v, want %+v", actualSubject, expectedSubject)
	}
}

func TestDecorateOnSuccessRunsInOrderBeforeAfterEvaluation(t *testing.T) {
	t.Parallel()

	const wantToken = "created:23"
	evaluationError := errors.New("after evaluation failed")
	var callbacks []string
	var callbackInput string
	var callbackOutput string
	var afterPolicyToken string
	var evaluatorToken string
	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(ctx context.Context, _ authz.Subject, checks []authz.Check) ([]authz.Decision, error) {
			callbacks = append(callbacks, "evaluator")
			evaluatorToken = authz.ConsistencyToken(ctx)
			if len(checks) != 1 || checks[0].Permission != "read" {
				t.Fatalf("after evaluator received checks %+v", checks)
			}

			return nil, evaluationError
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	policy := authz.Policy[testInput, string]{
		After: func(ctx context.Context, input *testInput, output *string) ([]authz.Check, error) {
			callbacks = append(callbacks, "after")
			afterPolicyToken = authz.ConsistencyToken(ctx)
			if input.ID != "23" || *output != "created" {
				t.Fatalf("After received input %+v and output %q", input, *output)
			}

			return []authz.Check{{Resource: input.AuthorizationResource(), Permission: "read"}}, nil
		},
	}
	operation := authz.Decorate(
		authorizer,
		policy,
		func(_ context.Context, _ *testInput) (string, error) {
			return "created", nil
		},
		authz.OnSuccess(func(ctx context.Context, input *testInput, output string) {
			callbacks = append(callbacks, "first")
			callbackInput = input.ID
			callbackOutput = output
			authz.SetConsistencyToken(ctx, "created:"+input.ID)
		}),
		authz.OnSuccess(func(ctx context.Context, input *testInput, output string) {
			callbacks = append(callbacks, "second")
			if authz.ConsistencyToken(ctx) != wantToken || input.ID != "23" || output != "created" {
				t.Errorf("second callback observed token %q, input %+v, output %q", authz.ConsistencyToken(ctx), input, output)
			}
		}),
	)

	output, err := operation(authz.WithConsistencyToken(withTestSubject(), ""), &testInput{ID: "23"})
	if !errors.Is(err, evaluationError) {
		t.Fatalf("operation error %v does not wrap after evaluator error", err)
	}
	if output != "created" {
		t.Fatalf("operation returned output %q, want original output", output)
	}
	if callbackInput != "23" || callbackOutput != "created" {
		t.Fatalf("first callback received input %q and output %q", callbackInput, callbackOutput)
	}
	if afterPolicyToken != wantToken || evaluatorToken != wantToken {
		t.Fatalf("after policy/evaluator observed tokens %q and %q, want %q", afterPolicyToken, evaluatorToken, wantToken)
	}
	if want := []string{"first", "second", "after", "evaluator"}; !reflect.DeepEqual(callbacks, want) {
		t.Fatalf("callback and after order is %v, want %v", callbacks, want)
	}
}

func TestDecorateOnSuccessIsOperationLocalAndStableAcrossRequests(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(evaluatorFunc(func(context.Context, authz.Subject, []authz.Check) ([]authz.Decision, error) {
		return nil, nil
	}))
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	var callbackInputs []string
	option := authz.OnSuccess(func(_ context.Context, input *testInput, output string) {
		callbackInputs = append(callbackInputs, input.ID+":"+output)
	})
	handler := func(_ context.Context, _ *testInput) (string, error) {
		return "result", nil
	}
	withCallback := authz.Decorate(authorizer, authz.Policy[testInput, string]{}, handler, option)
	withoutCallback := authz.Decorate(authorizer, authz.Policy[testInput, string]{}, handler)

	for _, id := range []string{"first", "second"} {
		if _, err = withCallback(withTestSubject(), &testInput{ID: id}); err != nil {
			t.Fatalf("operation with callback returned an error: %v", err)
		}
	}
	if _, err = withoutCallback(withTestSubject(), &testInput{ID: "other"}); err != nil {
		t.Fatalf("operation without callback returned an error: %v", err)
	}
	if want := []string{"first:result", "second:result"}; !reflect.DeepEqual(callbackInputs, want) {
		t.Fatalf("callback inputs are %v, want %v", callbackInputs, want)
	}
}

func TestDecorateOnSuccessSkipsDeniedPrecheckAndHandlerErrors(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(
		evaluatorFunc(func(context.Context, authz.Subject, []authz.Check) ([]authz.Decision, error) {
			return []authz.Decision{{Allowed: false}}, nil
		}),
		authz.WithMode(authz.Enforce),
	)
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	callbackCalls := 0
	option := authz.OnSuccess(func(context.Context, *testInput, string) {
		callbackCalls++
	})
	denied := authz.Decorate(
		authorizer,
		authz.ResourcePolicy[testInput, string]("create"),
		func(context.Context, *testInput) (string, error) {
			return "unexpected", nil
		},
		option,
	)
	if _, err = denied(withTestSubject(), &testInput{ID: "24"}); err == nil {
		t.Fatal("denied operation returned no error")
	}
	var deniedError *authz.DeniedError
	if !errors.As(err, &deniedError) {
		t.Fatalf("denied operation returned %v, want DeniedError", err)
	}

	handlerError := errors.New("operation failed")
	failed := authz.Decorate(
		authorizer,
		authz.Policy[testInput, string]{},
		func(context.Context, *testInput) (string, error) {
			return "partial", handlerError
		},
		option,
	)
	if _, err = failed(withTestSubject(), &testInput{ID: "25"}); !errors.Is(err, handlerError) {
		t.Fatalf("handler error %v does not wrap operation error", err)
	}
	if callbackCalls != 0 {
		t.Fatalf("success callback ran %d times after unsuccessful operations", callbackCalls)
	}
}

func TestDecorateRejectsInvalidOperationOptions(t *testing.T) {
	t.Parallel()

	authorizer, err := authz.NewAuthorization(evaluatorFunc(func(context.Context, authz.Subject, []authz.Check) ([]authz.Decision, error) {
		return nil, nil
	}))
	if err != nil {
		t.Fatalf("NewAuthorization returned an error: %v", err)
	}

	var nilOption authz.OperationOption[testInput, string]
	for name, option := range map[string]authz.OperationOption[testInput, string]{
		"nil option":       nilOption,
		"nil success call": authz.OnSuccess[testInput, string](nil),
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("Decorate did not panic for invalid operation configuration")
				}
			}()
			authz.Decorate(
				authorizer,
				authz.Policy[testInput, string]{},
				func(context.Context, *testInput) (string, error) { return "", nil },
				option,
			)
		})
	}
}

func TestDeniedErrorHasNoHTTPStatusContract(t *testing.T) {
	t.Parallel()

	var err error = &authz.DeniedError{
		Phase: "before",
		Check: authz.Check{Resource: authz.Resource{Type: "campaign", ID: "13"}, Permission: "read"},
	}
	if got := fmt.Sprintf("%v", err); got != `permission "read" denied on campaign:13` {
		t.Fatalf("DeniedError string is %q", got)
	}

	type statusCoder interface {
		StatusCode() int
	}
	var statusError statusCoder
	if errors.As(err, &statusError) {
		t.Fatal("DeniedError unexpectedly implements an HTTP status-code contract")
	}
}
