package manifest

import (
	"reflect"
	"testing"
)

const surging = `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: default-surge}
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 500m, memory: 1Gi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: one-replica}
spec:
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 100m, memory: 256Mi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: absolute}
spec:
  replicas: 4
  strategy: {rollingUpdate: {maxSurge: 2}}
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 100m, memory: 256Mi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: percent}
spec:
  replicas: 10
  strategy: {rollingUpdate: {maxSurge: "50%"}}
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 100m, memory: 256Mi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: no-surge}
spec:
  replicas: 2
  strategy: {rollingUpdate: {maxSurge: 0, maxUnavailable: 1}}
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 100m, memory: 256Mi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: recreate}
spec:
  strategy: {type: Recreate}
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 1, memory: 2Gi}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: store}
spec:
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 1, memory: 2Gi}}
`

func TestAnalyseSurge(t *testing.T) {
	objs, err := Parse(surging)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, g := range Analyse(objs).Groups {
		for _, p := range g.Pods {
			got[p.Workload] = p.Surge
		}
	}
	want := map[string]int64{
		"Deployment/default-surge": 1, // 25% of 3, rounded up
		"Deployment/one-replica":   1, // 25% of 1, rounded up: a whole extra pod
		"Deployment/absolute":      2,
		"Deployment/percent":       5,
		"Deployment/no-surge":      0,
		"Deployment/recreate":      0,
		"StatefulSet/store":        0,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("surge:\n got %v\nwant %v", got, want)
	}
}

func TestScaledInt(t *testing.T) {
	for _, c := range []struct {
		v        any
		replicas int64
		want     int64
	}{
		{nil, 4, 1}, {nil, 5, 2}, {nil, 0, 0},
		{float64(3), 1, 3}, {"2", 1, 2}, {"100%", 3, 3}, {"1%", 3, 1},
		{"x%", 3, 0}, {"bad", 3, 0}, {float64(-1), 3, 0}, {true, 3, 0},
	} {
		if got := scaledInt(c.v, c.replicas, "25%"); got != c.want {
			t.Errorf("scaledInt(%v, %d) = %d, want %d", c.v, c.replicas, got, c.want)
		}
	}
}

func TestRolled(t *testing.T) {
	current, err := Parse(`---
apiVersion: apps/v1
kind: Deployment
metadata: {name: same}
spec:
  replicas: 1
  template: {spec: {containers: [{name: c, image: a:1}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: bumped}
spec:
  template: {spec: {containers: [{name: c, image: a:1}]}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: store}
spec:
  template: {spec: {containers: [{name: c, image: db:1}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: removed}
spec:
  template: {spec: {containers: [{name: c, image: a:1}]}}
`)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := Parse(`---
apiVersion: apps/v1
kind: Deployment
metadata: {name: same}
spec:
  replicas: 3
  template: {spec: {containers: [{name: c, image: a:1}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: bumped}
spec:
  template: {spec: {containers: [{name: c, image: a:2}]}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: store}
spec:
  template: {spec: {initContainers: [{name: i, image: db:1}], containers: [{name: c, image: db:1}]}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: added}
spec:
  template: {spec: {containers: [{name: c, image: a:1}]}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg}
data: {k: v}
`)
	if err != nil {
		t.Fatal(err)
	}
	// A replica change alone does not roll pods, and a new workload has no
	// old pods to surge past.
	want := map[string]bool{"Deployment/bumped": true, "StatefulSet/store": true}
	if got := Rolled(current, planned); !reflect.DeepEqual(got, want) {
		t.Fatalf("Rolled = %v, want %v", got, want)
	}
}

func TestAnalyseReadsThePriorityClass(t *testing.T) {
	objs, err := Parse(`---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: clickhouse}
spec:
  template:
    spec:
      priorityClassName: datastores
      containers:
        - name: c
          resources: {requests: {cpu: 1, memory: 2Gi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  template:
    spec:
      containers:
        - name: c
          resources: {requests: {cpu: 1, memory: 2Gi}}
`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, g := range Analyse(objs).Groups {
		for _, p := range g.Pods {
			got[p.Workload] = p.PriorityClass
		}
	}
	want := map[string]string{"StatefulSet/clickhouse": "datastores", "Deployment/app": ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("priority classes:\n got %v\nwant %v", got, want)
	}
}
