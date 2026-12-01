package multirepo

import (
	"crypto/sha512"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/internal/testutils/simulator"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

func TestValidateRepoMapMappingPolicy(t *testing.T) {
	validRepositories := map[string][]string{
		"repo-a": {"https://example.com/a"},
		"repo-b": {"https://example.com/b"},
	}

	tests := []struct {
		name    string
		mapping *Mapping
		wantErr string
	}{
		{
			name: "threshold at lower and upper bounds",
			mapping: &Mapping{
				Paths:        []string{"*"},
				Repositories: []string{"repo-a", "repo-b"},
				Threshold:    2,
			},
		},
		{
			name: "threshold one with one repository",
			mapping: &Mapping{
				Paths:        []string{"targets/*"},
				Repositories: []string{"repo-a"},
				Threshold:    1,
			},
		},
		{
			name: "zero threshold",
			mapping: &Mapping{
				Paths:        []string{"*"},
				Repositories: []string{"repo-a", "repo-b"},
				Threshold:    0,
			},
			wantErr: "threshold must be between 1 and 2",
		},
		{
			name: "negative threshold",
			mapping: &Mapping{
				Paths:        []string{"*"},
				Repositories: []string{"repo-a"},
				Threshold:    -1,
			},
			wantErr: "threshold must be between 1 and 1",
		},
		{
			name: "threshold larger than assigned repositories",
			mapping: &Mapping{
				Paths:        []string{"*"},
				Repositories: []string{"repo-a"},
				Threshold:    2,
			},
			wantErr: "threshold must be between 1 and 1",
		},
		{
			name: "nil paths",
			mapping: &Mapping{
				Paths:        nil,
				Repositories: []string{"repo-a"},
				Threshold:    1,
			},
			wantErr: "paths must not be empty",
		},
		{
			name: "empty paths",
			mapping: &Mapping{
				Paths:        []string{},
				Repositories: []string{"repo-a"},
				Threshold:    1,
			},
			wantErr: "paths must not be empty",
		},
		{
			name: "no assigned repositories",
			mapping: &Mapping{
				Paths:        []string{"*"},
				Repositories: []string{},
				Threshold:    1,
			},
			wantErr: "threshold must be between 1 and 0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRepoMap(&MultiRepoMapType{
				Repositories: validRepositories,
				Mapping:      []*Mapping{tt.mapping},
			})
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestNewConfigRejectsInvalidMappingPolicy(t *testing.T) {
	rootBytes := []byte(`{"signatures":[],"signed":{}}`)
	roots := map[string][]byte{
		"repo-a": rootBytes,
		"repo-b": rootBytes,
	}

	tests := []struct {
		name    string
		mapJSON string
		wantErr string
	}{
		{
			name: "zero threshold",
			mapJSON: `{
				"repositories": {"repo-a": ["https://example.com/a"]},
				"mapping": [{
					"paths": ["*"],
					"repositories": ["repo-a"],
					"threshold": 0
				}]
			}`,
			wantErr: "threshold must be between 1 and 1",
		},
		{
			name: "empty paths",
			mapJSON: `{
				"repositories": {"repo-a": ["https://example.com/a"]},
				"mapping": [{
					"paths": [],
					"repositories": ["repo-a"],
					"threshold": 1
				}]
			}`,
			wantErr: "paths must not be empty",
		},
		{
			name: "threshold exceeds mapping repositories",
			mapJSON: `{
				"repositories": {
					"repo-a": ["https://example.com/a"],
					"repo-b": ["https://example.com/b"]
				},
				"mapping": [{
					"paths": ["*"],
					"repositories": ["repo-a"],
					"threshold": 2
				}]
			}`,
			wantErr: "threshold must be between 1 and 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewConfig([]byte(tt.mapJSON), roots)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestHashesEqualRequiresExactAlgorithmSet(t *testing.T) {
	sha256Value := []byte("sha256-hash-value")
	sha512Value := []byte("sha512-hash-value")

	tests := []struct {
		name     string
		source   metadata.Hashes
		expected metadata.Hashes
		want     bool
	}{
		{
			name:     "identical single algorithm",
			source:   metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			expected: metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			want:     true,
		},
		{
			name: "identical algorithm sets and values",
			source: metadata.Hashes{
				"sha256": metadata.HexBytes(sha256Value),
				"sha512": metadata.HexBytes(sha512Value),
			},
			expected: metadata.Hashes{
				"sha256": metadata.HexBytes(sha256Value),
				"sha512": metadata.HexBytes(sha512Value),
			},
			want: true,
		},
		{
			name:     "source lacks an announced algorithm",
			source:   metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			expected: metadata.Hashes{"sha256": metadata.HexBytes(sha256Value), "sha512": metadata.HexBytes(sha512Value)},
			want:     false,
		},
		{
			name:     "expected lacks an announced algorithm",
			source:   metadata.Hashes{"sha256": metadata.HexBytes(sha256Value), "sha512": metadata.HexBytes(sha512Value)},
			expected: metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			want:     false,
		},
		{
			name: "shared algorithm does not hide different algorithm sets",
			source: metadata.Hashes{
				"sha256": metadata.HexBytes(sha256Value),
				"sha512": metadata.HexBytes(sha512Value),
			},
			expected: metadata.Hashes{
				"sha256": metadata.HexBytes(sha256Value),
				"sha384": metadata.HexBytes([]byte("sha384-hash-value")),
			},
			want: false,
		},
		{
			name:     "same algorithm with different value",
			source:   metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			expected: metadata.Hashes{"sha256": metadata.HexBytes([]byte("different-hash-value"))},
			want:     false,
		},
		{
			name:     "both empty",
			source:   metadata.Hashes{},
			expected: metadata.Hashes{},
			want:     true,
		},
		{
			name:     "empty source and non-empty expected",
			source:   metadata.Hashes{},
			expected: metadata.Hashes{"sha256": metadata.HexBytes(sha256Value)},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.source.Equal(tt.expected))
			assert.Equal(t, tt.want, tt.expected.Equal(tt.source))
		})
	}
}

func newSimulatorUpdater(t *testing.T, repository *simulator.TestRepository) *updater.Updater {
	t.Helper()
	cfg, err := repository.GetUpdaterConfig()
	require.NoError(t, err)
	repoUpdater, err := updater.New(cfg)
	require.NoError(t, err)
	return repoUpdater
}

func TestFreezeVotingRepositoriesBeforeQuery(t *testing.T) {
	clientA := &updater.Updater{}
	clientB := &updater.Updater{}
	clientC := &updater.Updater{}
	mapping := &Mapping{Repositories: []string{"repo-a", "repo-b", "repo-c"}}
	clients := map[string]*updater.Updater{
		"repo-a": clientA,
		"repo-b": clientB,
		"repo-c": clientC,
	}
	skip := map[string]bool{"repo-b": true}

	voters := freezeVotingRepositories(mapping, clients, skip)
	require.Len(t, voters, 2)
	assert.Equal(t, "repo-a", voters[0].name)
	assert.Same(t, clientA, voters[0].client)
	assert.Equal(t, "repo-c", voters[1].name)
	assert.Same(t, clientC, voters[1].client)

	mapping.Repositories[0] = "changed"
	mapping.Repositories = append(mapping.Repositories, "repo-d")
	clients["repo-d"] = &updater.Updater{}

	assert.Len(t, voters, 2)
	assert.Equal(t, "repo-a", voters[0].name)
	assert.Same(t, clientA, voters[0].client)
}

func newSecurityConsensusClient(mapping *Mapping, clients map[string]*updater.Updater) *MultiRepoClient {
	return &MultiRepoClient{
		TUFClients: clients,
		Config: &MultiRepoConfig{
			RepoMap: &MultiRepoMapType{
				Repositories: map[string][]string{
					"repo-a":    {"https://example.com/a"},
					"repo-b":    {"https://example.com/b"},
					"repo-late": {"https://example.com/late"},
				},
				Mapping: []*Mapping{mapping},
			},
		},
	}
}

func TestGetTargetInfoConsensusRequiresExactHashes(t *testing.T) {
	const targetPath = "release/file.txt"
	content := []byte("multi-repository consensus content")

	t.Run("identical hash sets reach threshold", func(t *testing.T) {
		repoA := simulator.NewTestRepository(t)
		repoA.AddTarget(metadata.TARGETS, content, targetPath)
		repoA.UpdateSnapshot()

		repoB := simulator.NewTestRepository(t)
		repoB.AddTarget(metadata.TARGETS, content, targetPath)
		repoB.UpdateSnapshot()

		repoLate := simulator.NewTestRepository(t)
		repoLate.AddTarget(metadata.TARGETS, content, targetPath)
		repoLate.UpdateSnapshot()

		client := newSecurityConsensusClient(&Mapping{
			Paths:        []string{"release/*"},
			Repositories: []string{"repo-a", "repo-b"},
			Threshold:    2,
			Terminating:  true,
		}, map[string]*updater.Updater{
			"repo-a":    newSimulatorUpdater(t, repoA),
			"repo-b":    newSimulatorUpdater(t, repoB),
			"repo-late": newSimulatorUpdater(t, repoLate),
		})

		targetInfo, repositories, err := client.GetTargetInfo(targetPath)
		require.NoError(t, err)
		require.NotNil(t, targetInfo)
		assert.Equal(t, int64(len(content)), targetInfo.Length)
		assert.Len(t, targetInfo.Hashes, 1)
		assert.ElementsMatch(t, []string{"repo-a", "repo-b"}, repositories)
	})

	t.Run("different hash algorithms do not reach threshold", func(t *testing.T) {
		repoA := simulator.NewTestRepository(t)
		repoA.AddTarget(metadata.TARGETS, content, targetPath)
		repoA.UpdateSnapshot()

		repoB := simulator.NewTestRepository(t)
		repoB.AddTarget(metadata.TARGETS, content, targetPath)
		sha512Sum := sha512.Sum512(content)
		repoB.Simulator.MDTargets.Signed.Targets[targetPath].Hashes = metadata.Hashes{
			"sha512": metadata.HexBytes(sha512Sum[:]),
		}
		repoB.UpdateSnapshot()

		client := newSecurityConsensusClient(&Mapping{
			Paths:        []string{"release/*"},
			Repositories: []string{"repo-a", "repo-b"},
			Threshold:    2,
			Terminating:  true,
		}, map[string]*updater.Updater{
			"repo-a": newSimulatorUpdater(t, repoA),
			"repo-b": newSimulatorUpdater(t, repoB),
		})

		targetInfo, repositories, err := client.GetTargetInfo(targetPath)
		require.Error(t, err)
		assert.Nil(t, targetInfo)
		assert.Nil(t, repositories)
		assert.ErrorContains(t, err, "target info not found")
	})
}
