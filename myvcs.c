#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <strings.h>
#include <dirent.h>
#include <assert.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include <arpa/inet.h>

#include "utils.h"
#include "sha1.h"

#define DEFAULT_DATABASE_DIRECTORY ".myvcs"
#define MAIN_BRANCH_NAME   "main"
#define DATABASE_PATH_LENGTH 1024
#define FAILURE_EXIT_CODE 128

typedef struct {
	const char* type;
	size_t size;
	uint8_t* data;
	void* base; // this is what needs to be freed / malloced
} Object;

enum {
	FILE_MODE_REGULAR = 0100644,
	FILE_MODE_EXECUTABLE = 0100755,
	FILE_MODE_SYMLINK = 0120000,
	FILE_MODE_DIRECTORY = 0040000,
	FILE_MODE_SUBMODULE = 0160000
};

typedef struct {
	uint32_t ctime_s;
	uint32_t ctime_ns;
	uint32_t mtime_s;
	uint32_t mtime_ns;
	uint32_t dev;
	uint32_t ino;
	uint32_t mode;
	uint32_t uid;
	uint32_t gid;
	uint32_t file_size;
	uint8_t hash[20];
	uint16_t flags;
	const char* path;
} IndexEntry;

typedef struct {
	uint32_t version;
	uint32_t count;
	uint32_t capacity;
	IndexEntry* entries;
	uint8_t hash[20];
} Index;

typedef struct TreeNode TreeNode;

struct TreeNode {
	size_t size;
	const char* name;
	size_t name_length;
	uint32_t mode;
	uint8_t hash[20];

	ARRAY(TreeNode*) children;

	// Serialised object
	Object object;
};

// A file inside a flattened tree, path is relative to the root
typedef struct {
	uint32_t mode;
	uint8_t hash[20];
	char* path;
} TreeEntry;

typedef ARRAY(TreeEntry) TreeEntryList;

// staged: HEAD vs index, unstaged: index vs disk
typedef struct {
	char staged;
	char unstaged;
	const char* path; // points into the index or the HEAD tree
} StatusEntry;

typedef struct {
	char hex[41];
} Hex;

typedef ARRAY(Hex) HexList;

typedef struct {
	const char* name;
	size_t name_length;
	const char* email;
	size_t email_length;
	time_t timestamp;
	long tz_offset; // seconds east of UTC
	char tz[6];
} CommitSignature;

// name, email and message point into the Object, which must outlive this
typedef struct {
	char tree[41];
	ARRAY(Hex) parents;
	CommitSignature author;
	CommitSignature committer;
	const char* message;
	size_t message_length;
} CommitInfo;

#define EMPTY_INDEX ((Index){.version = 2})

// Commands
static void myvcs_init(Args* args);
static void myvcs_hash_objects(Args* args);
static void myvcs_rev_parse(Args* args);
static void myvcs_cat_file(Args* args);
static void myvcs_add(Args* args);
static void myvcs_rm(Args* args);
static void myvcs_ls_files(Args* args);
static void myvcs_write_tree(Args* args);
static void myvcs_commit(Args* args);
static void myvcs_log(Args* args);
static void myvcs_ls_tree(Args* args);
static void myvcs_branch(Args* args);
static void myvcs_tag(Args* args);
static void myvcs_switch(Args* args);
static void myvcs_status(Args* args);
static void myvcs_commit_tree(Args* args);
static void myvcs_update_ref(Args* args);

// Helpers
static const char* myvcs_database_directory(void);
static void myvcs_database_path(char out[DATABASE_PATH_LENGTH], const char* format, ...) __attribute__((format(printf, 2, 3)));
static bool myvcs_is_database_directory(const char* path);
static bool myvcs_path_in_database(const char* path);
static char* myvcs_path_clean(const char* path);
static Object myvcs_object_load(const char hex[41]);
static Object myvcs_object_create_from_file(const char* type, const char* file_path);
static void myvcs_object_write(const char hex[41], Object object);
static bool myvcs_object_check_type(const char* type);
static bool myvcs_object_exists(const char hex[41]);
static void myvcs_object_expect_type(const char hex[41], const char* type);
static void myvcs_ref_write(const char* ref_path, const char hex[41]);
static void myvcs_ref_delete(const char* ref_path);
static Index myvcs_index_read(void);
static void myvcs_index_add(Index* index, IndexEntry entry);
static void myvcs_index_add_file(Index* index, const char* path);
static IndexEntry myvcs_index_entry_create(const char* path, const struct stat* file_stat, const uint8_t hash[20]);
static void myvcs_index_add_folder(Index* index, const char* folder);
static void myvcs_index_remove_range(Index* index, size_t start, size_t count);
static size_t myvcs_index_remove_missing(Index* index, const char* path);
static int myvcs_index_entry_compare(const void* a, const void* b);
static void myvcs_index_write(Index index);
static size_t myvcs_index_lower_bound(const Index* index, const char* path);
static char myvcs_worktree_compare(const IndexEntry* entry, const struct stat* index_stat);
static void myvcs_untracked_collect(const Index* index, const char* dir, StringList* paths);
static void myvcs_worktree_remove(const char* path);
static bool myvcs_worktree_path_valid(const char* path);
static bool myvcs_worktree_can_write(const Index* index, const bool* removed, const char* path);
static void myvcs_worktree_write(const TreeEntry* entry);
static void myvcs_checkout_commit(const char hex[41]);
static uint32_t mode_from_state(mode_t mode);
static TreeNode* myvcs_tree_build(Index index, size_t start, size_t end, size_t prefix_len);
static void myvcs_tree_write(TreeNode* root);
static void myvcs_tree_print(Object object, FILE* f);
static void myvcs_tree_flatten(const char hex[41], const char* prefix, TreeEntryList* entries);
static void myvcs_head_tree(TreeEntryList* entries);
static bool tree_entry_equal(const TreeEntry* entry, uint32_t mode, const uint8_t hash[20]);
static char* myvcs_author_name(void);
static char* myvcs_author_email(void);
static char* myvcs_committer_name(void);
static char* myvcs_committer_email(void);
static bool myvcs_head_commit(char out[41], char** ref_path);
static bool myvcs_resolve(const char* name, char out[41]);
static void myvcs_resolve_commit(const char* name, char out[41]);
static bool myvcs_follow_ref(const char* ref_path, char out[41], int depth, char** final_ref);
static void myvcs_commit_object_create(const char tree_hex[41], HexList parents, const char* message, char out[41]);
static bool myvcs_commit_parse(Object object, CommitInfo* info);
static void myvcs_commit_info_free(CommitInfo* info);
static bool myvcs_commit_is_ancestor(const char ancestor[41], const char hex[41]);
static bool commit_parse_signature(const char* line, size_t length, CommitSignature* sig);
static bool hex_hash_valid(const char* s, size_t length);
static bool myvcs_branch_name_valid(const char* name);
static void myvcs_branch_new_path(const char* name, char ref_path[DATABASE_PATH_LENGTH]);
static const char* myvcs_branch_name_from_path(const char* ref_path);
static void myvcs_head_write(const char* value);
static void myvcs_head_write_branch(const char* name);
static void myvcs_branch_collect(const char* dir, const char* prefix, StringList* names);
static int myvcs_branch_name_compare(const void* a, const void* b);
static void myvcs_tag_object_create(const char target_hex[41], const char* name, const char* message, char out[41]);
static void myvcs_peel_tag(char hex[41]);

// Zlib helpers
static Buffer zlib_compress(size_t size, const void* data);
static Buffer zlib_uncompress(size_t size, const void* data);

static uint8_t zeroes[64] = {0};

int main(int argc, char** argv) {
	if (argc < 2) {
		fprintf(stderr, "error: no subcommand provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	Args args = (Args) {
		1, argc, argv
	};

	const char* subcommand = args_next(&args);
	if (strcmp(subcommand, "init") == 0) {
		myvcs_init(&args);
	} else if (strcmp(subcommand, "hash-object") == 0) {
		myvcs_hash_objects(&args);
	} else if (strcmp(subcommand, "rev-parse") == 0) {
	    myvcs_rev_parse(&args);
	} else if (strcmp(subcommand, "cat-file") == 0) {
		myvcs_cat_file(&args);
	} else if (strcmp(subcommand, "add") == 0) {
		myvcs_add(&args);
	} else if (strcmp(subcommand, "rm") == 0) {
		myvcs_rm(&args);
	} else if (strcmp(subcommand, "ls-files") == 0) {
		myvcs_ls_files(&args);
	} else if (strcmp(subcommand, "write-tree") == 0) {
		myvcs_write_tree(&args);
	} else if (strcmp(subcommand, "commit") == 0) {
		myvcs_commit(&args);
	} else if (strcmp(subcommand, "log") == 0) {
		myvcs_log(&args);
	} else if (strcmp(subcommand, "ls-tree") == 0) {
		myvcs_ls_tree(&args);
	} else if (strcmp(subcommand, "branch") == 0) {
		myvcs_branch(&args);
	} else if (strcmp(subcommand, "tag") == 0) {
		myvcs_tag(&args);
	} else if (strcmp(subcommand, "switch") == 0) {
		myvcs_switch(&args);
	} else if (strcmp(subcommand, "status") == 0) {
		myvcs_status(&args);
	} else if (strcmp(subcommand, "commit-tree") == 0) {
		myvcs_commit_tree(&args);
	} else if (strcmp(subcommand, "update-ref") == 0) {
		myvcs_update_ref(&args);
	} else {
		fprintf(stderr, "error: unknown subcommand %s\n", subcommand);
		exit(FAILURE_EXIT_CODE);
	}

	return 0;
}

void myvcs_init(Args* args) {
	(void)args;

	if (folder_exists(myvcs_database_directory())) {
		fprintf(stderr, "error: repository already exists\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (mkdir(myvcs_database_directory(), 0777) != 0 && errno != EEXIST) {
		fprintf(stderr, "error: could not create %s\n", myvcs_database_directory());
		exit(FAILURE_EXIT_CODE);
	}

	char path[DATABASE_PATH_LENGTH];
	myvcs_database_path(path, "objects");
	mkdir(path, 0777);
	myvcs_database_path(path, "refs");
	mkdir(path, 0777);
	myvcs_database_path(path, "refs/heads");
	mkdir(path, 0777);

	myvcs_database_path(path, "HEAD");
	FILE *f = fopen(path, "w"); // current branch
	if (f == NULL) {
		fprintf(stderr, "error: could not open %s\n", path);
		exit(FAILURE_EXIT_CODE);
	}
	fprintf(f, "ref: refs/heads/" MAIN_BRANCH_NAME "\n");
	fclose(f);

	fprintf(stdout, "repository initialised\n");
}

void myvcs_hash_objects(Args* args) {
	const char* type = "blob";
	const char* arg;

	bool write = false;

	int file_count = 0;
	const char** file_paths = malloc(args->argc * sizeof(char*));

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-t") == 0) {
				type = args_next(args);
				if (type == NULL) {
					fprintf(stderr, "error: type not provided\n");
					exit(FAILURE_EXIT_CODE);
				}
				if (!myvcs_object_check_type(type)) {
					fprintf(stderr, "error: unknown type '%s' expected (blob | tree | commit | tag)\n", type);
					exit(FAILURE_EXIT_CODE);
				}
			} else if (strcmp(arg, "-w") == 0) {
				write = true;
			} else {
				fprintf(stderr, "error: unknown flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}
		file_paths[file_count++] = arg;
	}

	for (int i = 0; i < file_count; ++i) {
		const char* file_path = file_paths[i];
		Object object = myvcs_object_create_from_file(type, file_path);

		uint8_t hash[20];
		sha1(object.size, object.data, hash);

		char hex[41];
		hash_to_string(hash, hex);

		if (write) {
			myvcs_object_write(hex, object);
		}

		fprintf(stdout, "%s\n", hex);

		free(object.base);
	}

	free(file_paths);
}

void myvcs_rev_parse(Args* args) {
    const char* arg;
    bool verify = false;
    ARRAY(const char*) revs = {0};

    while ((arg = args_next(args)) != NULL) {
        if (arg[0] == '-') {
            if (strcmp(arg, "--verify") == 0) {
                verify = true;
            } else {
                fprintf(stderr, "error: unknown flag '%s'\n", arg);
                exit(FAILURE_EXIT_CODE);
            }
            continue;
        }

        array_append(&revs, arg);
    }

    if (verify && revs.length > 1) {
        fprintf(stderr, "fatal: Needed a single revision\n");
        exit(FAILURE_EXIT_CODE);
    }

    for (size_t i = 0; i < revs.length; ++i) {
        const char* name = revs.data[i];
        char hex[41];

        if (myvcs_resolve(name, hex)) {
            if (verify) {
                char path[DATABASE_PATH_LENGTH];
                myvcs_database_path(path, "objects/%c%c/%s", hex[0], hex[1], hex+2);

                if (!file_exists(path)) {
                    fprintf(stderr, "fatal: Needed a single revision\n");
                    exit(FAILURE_EXIT_CODE);
                }
            }

            fprintf(stdout, "%s\n", hex);
        } else {
            fprintf(stderr, "fatal: ambiguous argument '%s': unknown revision or path not in the working tree.\n", name);
            exit(FAILURE_EXIT_CODE);
        }
    }
}

void myvcs_cat_file(Args* args) {
	const char* arg;
	const char* rev = NULL;
	enum {CAT_OP_NONE, CAT_OP_PRINT, CAT_OP_TYPE, CAT_OP_SIZE} cat_op = 0;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (cat_op != CAT_OP_NONE) {
				fprintf(stderr, "error: operation mode already defined\n");
				exit(FAILURE_EXIT_CODE);
			}
			if (strcmp(arg, "-p") == 0) {
				cat_op = CAT_OP_PRINT;
			} else if (strcmp(arg, "-t") == 0) {
				cat_op = CAT_OP_TYPE;
			} else if (strcmp(arg, "-s") == 0) {
				cat_op = CAT_OP_SIZE;
			} else {
				fprintf(stderr, "error: unknown flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}

		if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (cat_op == CAT_OP_NONE) {
		fprintf(stderr, "error: operation mode not defined\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (rev == NULL) {
		fprintf(stderr, "error: hash not provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	char hex[41];
	if (!myvcs_resolve(rev, hex)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
		exit(FAILURE_EXIT_CODE);
	}

	Object object = myvcs_object_load(hex);

	switch (cat_op) {
	case CAT_OP_TYPE:
		fputs(object.type, stdout);
		fputc('\n', stdout);
		break;
	case CAT_OP_SIZE:
		fprintf(stdout, "%zu\n", object.size);
		break;
	case CAT_OP_PRINT:
		if (strcmp(object.type, "tree") == 0) { // Pretty print tree
			myvcs_tree_print(object, stdout);
		} else {
			fwrite(object.data, object.size, 1, stdout);
		}
		break;
	case CAT_OP_NONE:
		break;
	}
}

void myvcs_add(Args* args) {
	const char* arg;

	int file_count = 0;
	const char** file_paths = malloc(args->argc * sizeof(char*));

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			fprintf(stderr, "error: unsupported flag '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		}
		file_paths[file_count++] = arg;
	}

	if (file_count == 0) {
		fprintf(stderr, "error: no files provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	Index index = myvcs_index_read();

	for (int i = 0; i < file_count; i++) {
		const char* file_path = file_paths[i];

		char* normal_path = myvcs_path_clean(file_path);

		// Files of the repository itself can not be added
		const size_t default_len = strlen(DEFAULT_DATABASE_DIRECTORY);
		const bool in_default = strncmp(normal_path, DEFAULT_DATABASE_DIRECTORY, default_len) == 0 &&
		                        (normal_path[default_len] == '\0' || normal_path[default_len] == '/');
		const bool in_git = strncmp(normal_path, ".git", 4) == 0 && (normal_path[4] == '\0' || normal_path[4] == '/');
		if (in_default || in_git || myvcs_path_in_database(normal_path)) {
			fprintf(stderr, "error: cannot add '%s', it is inside the repository folder\n", file_path);
			exit(FAILURE_EXIT_CODE);
		}

		// Files missing from the disk are removed from the index, so deletes can be staged as well
		const size_t removed = myvcs_index_remove_missing(&index, normal_path);

		if (normal_path[0] == '\0' || folder_exists(normal_path)) {
			myvcs_index_add_folder(&index, normal_path);
		} else if (file_exists(normal_path)) {
			myvcs_index_add_file(&index, normal_path);
		} else if (removed == 0) {
			fprintf(stderr, "error: file '%s' does not exist\n", file_path);
			exit(FAILURE_EXIT_CODE);
		}

		free(normal_path);
	}

	free(file_paths);
	myvcs_index_write(index);
}

void myvcs_rm(Args* args) {
	const char* arg;
	bool cached = false;
	bool force = false;
	bool recursive = false;

	int path_count = 0;
	const char** paths = malloc(args->argc * sizeof(char*));
	assert(paths != NULL);

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "--cached") == 0) {
				cached = true;
			} else if (strcmp(arg, "-f") == 0) {
				force = true;
			} else if (strcmp(arg, "-r") == 0) {
				recursive = true;
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}
		paths[path_count++] = arg;
	}

	if (path_count == 0) {
		fprintf(stderr, "error: no files provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	TreeEntryList head = {0};
	myvcs_head_tree(&head);

	Index index = myvcs_index_read();
	struct stat index_stat = {0};
	char index_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(index_path, "index");
	stat(index_path, &index_stat);

	// 1. Select the entries, a path matches itself and everything inside it
	bool* selected = calloc(index.count + 1, sizeof(bool));
	assert(selected != NULL);

	for (int i = 0; i < path_count; i++) {
		char* path = myvcs_path_clean(paths[i]);
		const size_t length = strlen(path);
		bool matched = false;

		for (size_t j = 0; j < index.count; j++) {
			const char* entry_path = index.entries[j].path;
			const bool exact = strcmp(entry_path, path) == 0;
			const bool inside = length == 0 || (strncmp(entry_path, path, length) == 0 && entry_path[length] == '/');
			if (!exact && !inside) continue;

			if (inside && !recursive) {
				fprintf(stderr, "fatal: not removing '%s' recursively without -r\n", paths[i]);
				exit(FAILURE_EXIT_CODE);
			}
			selected[j] = true;
			matched = true;
		}

		if (!matched) {
			fprintf(stderr, "fatal: '%s' did not match any files\n", paths[i]);
			exit(FAILURE_EXIT_CODE);
		}
		free(path);
	}

	// 2. Check all of them before deleting anything, so that no unsaved work is lost
	if (!force) {
		bool safe = true;
		size_t h = 0;

		for (size_t i = 0; i < index.count; i++) {
			if (!selected[i]) continue;
			const IndexEntry* entry = &index.entries[i];

			const char change = myvcs_worktree_compare(entry, &index_stat);
			if (change == 'D') continue; // already gone from the disk

			// Both lists are sorted by path
			while (h < head.length && strcmp(head.data[h].path, entry->path) < 0) h++;
			const bool in_head = h < head.length && strcmp(head.data[h].path, entry->path) == 0;

			const bool edited = change == 'M';
			const bool staged = !in_head || head.data[h].mode != entry->mode || memcmp(head.data[h].hash, entry->hash, 20) != 0;

			if (edited && staged) {
				fprintf(stderr, "error: '%s' has staged content different from both the file and the HEAD, use -f to force\n", entry->path);
				safe = false;
			} else if (staged && !cached) {
				fprintf(stderr, "error: '%s' has changes staged in the index, use --cached to keep the file or -f to force\n", entry->path);
				safe = false;
			} else if (edited && !cached) {
				fprintf(stderr, "error: '%s' has local modifications, use --cached to keep the file or -f to force\n", entry->path);
				safe = false;
			}
		}

		if (!safe) exit(FAILURE_EXIT_CODE);
	}


	// 3. Delete the files and drop their entries
	size_t kept = 0;
	for (size_t i = 0; i < index.count; i++) {
		const IndexEntry entry = index.entries[i];
		if (!selected[i]) {
			index.entries[kept++] = entry;
			continue;
		}

		if (!cached) myvcs_worktree_remove(entry.path);
		fprintf(stdout, "rm '%s'\n", entry.path);
		free((void*)entry.path);
	}
	index.count = kept;
	myvcs_index_write(index);

	for (size_t i = 0; i < head.length; i++) free(head.data[i].path);
	array_free(&head);
	free(selected);
	free(paths);
}

void myvcs_ls_files(Args* args) {
	const char* arg;
	bool stage = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-s") == 0 || strcmp(arg, "--stage") == 0) {
				stage = true;
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
		}
	}

	const Index index = myvcs_index_read();
	for (size_t i = 0; i < index.count; i++) {
		const IndexEntry* entry = &index.entries[i];
		if (stage) {
			char hex[41];
			hash_to_string(entry->hash, hex);
			printf("%o %s %u\t%s\n", entry->mode, hex, (entry->flags >> 12) & 0x3, entry->path);
		} else {
			printf("%s\n", entry->path);
		}
	}
}

void myvcs_write_tree(Args* args) {
	(void)args;

	Index index = myvcs_index_read();
	if (index.count > 0) {
		TreeNode* root = myvcs_tree_build(index, 0, index.count, 0);
		myvcs_tree_write(root);
		char hex[41];
		hash_to_string(root->hash, hex);
		fprintf(stdout, "%s\n", hex);
	}
}

void myvcs_commit(Args* args) {
	const char* arg;
	const char* message = NULL;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-m") == 0) {
				message = args_next(args);
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
		} else {
			fprintf(stderr, "error: unexpected argument '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (message == NULL) {
		fprintf(stderr, "error: commit requires a message\n");
		exit(FAILURE_EXIT_CODE);
	}

	char* ref = NULL;
	char parent_hash[41];
	bool has_parent = myvcs_head_commit(parent_hash, &ref);

	if (ref == NULL) {
		fprintf(stderr, "error: in DETACHED state checkout to a branch to commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	// With a parent an empty index means every file was deleted
	Index index = myvcs_index_read();
	if (index.count == 0 && !has_parent) {
		fprintf(stderr, "error: nothing to commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	TreeNode* root = myvcs_tree_build(index, 0, index.count, 0);
	myvcs_tree_write(root);

	char tree_hex[41];
	hash_to_string(root->hash, tree_hex);

	if (has_parent) {
		Object parent_commit_object = myvcs_object_load(parent_hash);
		if (strcmp(parent_commit_object.type, "commit") != 0) {
			fprintf(stderr, "error: ref stored unknown object\n");
			exit(FAILURE_EXIT_CODE);
		}

		CommitInfo parent_commit;
		if (!myvcs_commit_parse(parent_commit_object, &parent_commit)) {
			fprintf(stderr, "error: corrupted commit %s\n", parent_hash);
			exit(FAILURE_EXIT_CODE);
		}

		if (strcmp(parent_commit.tree, tree_hex) == 0) {
			fprintf(stderr, "error: nothing to commit\n");
			exit(FAILURE_EXIT_CODE);
		}

		myvcs_commit_info_free(&parent_commit);
		free(parent_commit_object.base);
	}

	HexList parents = {0};
	if (has_parent) {
		Hex parent;
		memcpy(parent.hex, parent_hash, 41);
		array_append(&parents, parent);
	}

	char commit_hex[41];
	myvcs_commit_object_create(tree_hex, parents, message, commit_hex);
	array_free(&parents);

	myvcs_ref_write(ref, commit_hex);
	free(ref);
}

void myvcs_log(Args* args) {
	const char* arg;
	const char* rev = NULL; // optional starting point, defaults to HEAD
	bool oneline = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (strcmp(arg, "--oneline") == 0) {
			oneline = true;
		} else if (arg[0] == '-') {
			fprintf(stderr, "error: unsupported flag '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		} else if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	// HEAD is always read, so it can be labelled wherever it shows up in the history
	char head_hash[41];
	char* ref = NULL;
	const bool has_head = myvcs_head_commit(head_hash, &ref);

	char commit_hash[41];
	if (rev != NULL) {
		if (!myvcs_resolve(rev, commit_hash)) {
			fprintf(stderr, "fatal: bad revision '%s'\n", rev);
			exit(FAILURE_EXIT_CODE);
		}
		myvcs_peel_tag(commit_hash);
	} else {
		if (!has_head) {
			fprintf(stderr, "error: your current branch does not have any commits yet\n");
			exit(0);
		}
		memcpy(commit_hash, head_hash, 41);
	}

	const char* branch_name = myvcs_branch_name_from_path(ref);

	while (true) {
		Object commit_object = myvcs_object_load(commit_hash);
		if (strcmp(commit_object.type, "commit") != 0) {
			fprintf(stderr, "error: object %s is a %s, not a commit\n", commit_hash, commit_object.type);
			exit(FAILURE_EXIT_CODE);
		}

		CommitInfo commit;
		if (!myvcs_commit_parse(commit_object, &commit)) {
			fprintf(stderr, "error: incomplete / corrupted commit %s\n", commit_hash);
			exit(FAILURE_EXIT_CODE);
		}

		const bool is_head = has_head && strcmp(commit_hash, head_hash) == 0;
		if (oneline) {
			fprintf(stdout, "%.7s", commit_hash);
		} else {
			fprintf(stdout, "commit %s", commit_hash);
		}

		if (is_head && branch_name && isatty(1)) {
			fprintf(stdout, " (HEAD -> %s)", branch_name);
		} else if (is_head && isatty(1)) {
			fprintf(stdout, " (HEAD)"); // detached HEAD
		}

		const bool has_parent = commit.parents.length > 0;
		const char* message = commit.message;
		size_t message_length = commit.message_length;

		if (oneline) {
			// The title is everything up to the first empty line
			while (message_length > 0) {
				Token line = chop_by_delim(&message, &message_length, '\n');
				if (line.length == 0) break;
				fprintf(stdout, " %.*s", (int)line.length, line.data);
			}
			fputc('\n', stdout);

			if (has_parent) memcpy(commit_hash, commit.parents.data[0].hex, 41);
			myvcs_commit_info_free(&commit);
			free(commit_object.base);

			if (!has_parent) break;
			continue;
		}

		fputc('\n', stdout);
		fprintf(stdout, "Author: %.*s <%.*s>\n",
		        (int)commit.author.name_length, commit.author.name,
		        (int)commit.author.email_length, commit.author.email);

		time_t local = commit.author.timestamp + commit.author.tz_offset;
		struct tm tm;
		char date[64];
		if (gmtime_r(&local, &tm) == NULL || strftime(date, sizeof(date), "%a %b %d %H:%M:%S %Y", &tm) == 0) {
			fprintf(stderr, "error: invalid date in commit %s\n", commit_hash);
			exit(FAILURE_EXIT_CODE);
		}
		fprintf(stdout, "Date:   %s %s\n", date, commit.author.tz);

		fputc('\n', stdout);
		while (message_length > 0) {
			Token line = chop_by_delim(&message, &message_length, '\n');
			fprintf(stdout, "    %.*s\n", (int)line.length, line.data);
		}

		if (has_parent) memcpy(commit_hash, commit.parents.data[0].hex, 41);

		myvcs_commit_info_free(&commit);
		free(commit_object.base);

		if (!has_parent) break;
		fputc('\n', stdout);
	}

	free(ref);
}

void myvcs_ls_tree(Args* args) {
	const char* arg;
	const char* rev = NULL;
	bool recursive = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-r") == 0) {
				recursive = true;
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}

		if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (rev == NULL) {
		fprintf(stderr, "error: tree-ish not provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	char hex[41];
	if (!myvcs_resolve(rev, hex)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
		exit(FAILURE_EXIT_CODE);
	}

	myvcs_peel_tag(hex);
	Object object = myvcs_object_load(hex);

	// A commit points at its tree, so follow it
	if (strcmp(object.type, "commit") == 0) {
		CommitInfo commit;
		if (!myvcs_commit_parse(object, &commit)) {
			fprintf(stderr, "error: incomplete / corrupted commit %s\n", hex);
			exit(FAILURE_EXIT_CODE);
		}

		memcpy(hex, commit.tree, 41);
		myvcs_commit_info_free(&commit);
		free(object.base);

		object = myvcs_object_load(hex);
	}

	if (strcmp(object.type, "tree") != 0) {
		fprintf(stderr, "fatal: not a tree object\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (recursive) {
		TreeEntryList entries = {0};
		myvcs_tree_flatten(hex, "", &entries);

		for (size_t i = 0; i < entries.length; i++) {
			const TreeEntry* entry = &entries.data[i];
			char entry_hex[41];
			hash_to_string(entry->hash, entry_hex);

			const char* type = (entry->mode == FILE_MODE_SUBMODULE) ? "commit" : "blob";
			fprintf(stdout, "%06o %s %s\t%s\n", entry->mode, type, entry_hex, entry->path);
			free(entry->path);
		}

		array_free(&entries);
	} else {
		myvcs_tree_print(object, stdout);
	}
	free(object.base);
}

void myvcs_branch(Args* args) {
	const char* arg;
	const char* branch = NULL;
	bool delete = false;
	bool force = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-d") == 0) {
				delete = true;
			} else if (strcmp(arg, "-D") == 0) {
				delete = true;
				force = true;
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}

		if (branch == NULL) {
			branch = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (delete && branch == NULL) {
		fprintf(stderr, "error: branch name not provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	char head_hex[41];
	char* head_ref = NULL;
	const bool has_head = myvcs_head_commit(head_hex, &head_ref);

	const char* current = myvcs_branch_name_from_path(head_ref);

	if (branch == NULL) { // Listing mode
		StringList names = {0};
		char refs_path[DATABASE_PATH_LENGTH];
		myvcs_database_path(refs_path, "refs/heads");
		myvcs_branch_collect(refs_path, "", &names);
		if (names.length > 0) qsort(names.data, names.length, sizeof(char*), myvcs_branch_name_compare);

		for (size_t i = 0; i < names.length; i++) {
			const bool is_current = current != NULL && strcmp(names.data[i], current) == 0;
			fprintf(stdout, "%s%s\n", is_current ? "* " : "  ", names.data[i]);
			free(names.data[i]);
		}

		array_free(&names);
		free(head_ref);
		return;
	}

	char ref_path[DATABASE_PATH_LENGTH];

	if (delete) { // Deleting mode
		if (!myvcs_branch_name_valid(branch)) {
			fprintf(stderr, "fatal: '%s' is not a valid branch name\n", branch);
			exit(FAILURE_EXIT_CODE);
		}

		myvcs_database_path(ref_path, "refs/heads/%s", branch);

		char hex[41];
		if (!myvcs_follow_ref(ref_path, hex, 0, NULL)) {
			fprintf(stderr, "error: branch '%s' not found\n", branch);
			exit(FAILURE_EXIT_CODE);
		}

		if (current != NULL && strcmp(branch, current) == 0) {
			fprintf(stderr, "error: cannot delete the current branch '%s'\n", branch);
			exit(FAILURE_EXIT_CODE);
		}

		// Commits that are only on this branch would be lost
		if (!force && (!has_head || !myvcs_commit_is_ancestor(hex, head_hex))) {
			fprintf(stderr, "error: branch '%s' is not fully merged, use -D to delete it anyway\n", branch);
			exit(FAILURE_EXIT_CODE);
		}

		myvcs_ref_delete(ref_path);
		fprintf(stdout, "Deleted branch %s (was %.7s).\n", branch, hex);
		free(head_ref);
		return;
	}

	// Creating mode
	myvcs_branch_new_path(branch, ref_path);

	if (!has_head) {
		fprintf(stderr, "fatal: not a valid object name: HEAD\n");
		exit(FAILURE_EXIT_CODE);
	}

	myvcs_ref_write(ref_path, head_hex);
	free(head_ref);
}

void myvcs_tag(Args* args) {
	const char* arg;
	const char* tag = NULL;
	const char* rev = NULL;
	const char* message = NULL;
	bool annotated = false;
	bool delete = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-a") == 0) {
				annotated = true;
			} else if (strcmp(arg, "-m") == 0) {
				message = args_next(args);
				if (message == NULL) {
					fprintf(stderr, "error: message not provided\n");
					exit(FAILURE_EXIT_CODE);
				}
				annotated = true; // -m implies -a
			} else if (strcmp(arg, "-d") == 0) {
				delete = true;
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}

		if (tag == NULL) {
			tag = arg;
		} else if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (!folder_exists(myvcs_database_directory())) {
		fprintf(stderr, "error: not a repository\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (tag == NULL) { // Listing mode
		if (annotated || delete) {
			fprintf(stderr, "error: tag name not provided\n");
			exit(FAILURE_EXIT_CODE);
		}

		StringList names = {0};
		char refs_path[DATABASE_PATH_LENGTH];
		myvcs_database_path(refs_path, "refs/tags");
		myvcs_branch_collect(refs_path, "", &names);
		if (names.length > 0) qsort(names.data, names.length, sizeof(char*), myvcs_branch_name_compare);

		for (size_t i = 0; i < names.length; i++) {
			fprintf(stdout, "%s\n", names.data[i]);
			free(names.data[i]);
		}

		array_free(&names);
		return;
	}

	if (!myvcs_branch_name_valid(tag)) { // Tags follow the same naming rules
		fprintf(stderr, "fatal: '%s' is not a valid tag name\n", tag);
		exit(FAILURE_EXIT_CODE);
	}

	if (annotated && message == NULL) {
		fprintf(stderr, "error: annotated tag requires a message\n");
		exit(FAILURE_EXIT_CODE);
	}

	char ref_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(ref_path, "refs/tags/%s", tag);

	if (delete) { // Deleting mode
		if (annotated || rev != NULL) {
			fprintf(stderr, "error: -d only takes a tag name\n");
			exit(FAILURE_EXIT_CODE);
		}

		char old_hex[41];
		if (!myvcs_follow_ref(ref_path, old_hex, 0, NULL)) {
			fprintf(stderr, "error: tag '%s' not found\n", tag);
			exit(FAILURE_EXIT_CODE);
		}

		myvcs_ref_delete(ref_path);
		fprintf(stdout, "Deleted tag '%s' (was %.7s)\n", tag, old_hex);
		return;
	}

	// Creating mode
	if (file_exists(ref_path) || folder_exists(ref_path)) {
		fprintf(stderr, "fatal: tag '%s' already exists\n", tag);
		exit(FAILURE_EXIT_CODE);
	}

	if (rev == NULL) rev = "HEAD";

	char hex[41];
	if (!myvcs_resolve(rev, hex)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
		exit(FAILURE_EXIT_CODE);
	}

	// myvcs_resolve accepts any 40 character hash, so make sure the object is there
	char object_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(object_path, "objects/%c%c/%s", hex[0], hex[1], hex+2);
	if (!file_exists(object_path)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
		exit(FAILURE_EXIT_CODE);
	}

	// A lightweight tag points at the target itself, an annotated one at a new tag object
	if (annotated) {
		char target_hex[41];
		memcpy(target_hex, hex, 41);
		myvcs_tag_object_create(target_hex, tag, message, hex);
	}

	myvcs_ref_write(ref_path, hex);
}

void myvcs_switch(Args* args) {
	const char* arg;
	const char* name = NULL;
	const char* rev = NULL;
	bool create = false;
	bool detach = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (strcmp(arg, "-c") == 0) {
			create = true;
		} else if (strcmp(arg, "--detach") == 0) {
			detach = true;
		} else if (arg[0] == '-') {
			fprintf(stderr, "error: unsupported flag '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		} else if (name == NULL) {
			name = arg;
		} else if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (create && detach) {
		fprintf(stderr, "error: -c and --detach can not be used together\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (rev != NULL && !create) {
		fprintf(stderr, "error: too many arguments\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (name == NULL && !detach) {
		fprintf(stderr, "error: branch name not provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	char head_hex[41];
	char* head_ref = NULL;
	const bool has_head = myvcs_head_commit(head_hex, &head_ref);

	char ref_path[DATABASE_PATH_LENGTH];
	char hex[41];

	if (create) {
		myvcs_branch_new_path(name, ref_path);

		if (rev != NULL) {
			myvcs_resolve_commit(rev, hex);
			myvcs_checkout_commit(hex);
			myvcs_ref_write(ref_path, hex);
		} else if (has_head) {
			// The new branch is at the same commit, so files and index stay as they are
			myvcs_ref_write(ref_path, head_hex);
		}
		// Without any commits there is nothing to point to, the first commit will create the branch

		myvcs_head_write_branch(name);
		fprintf(stderr, "Switched to a new branch '%s'\n", name);
	} else if (detach) {
		myvcs_resolve_commit(name != NULL ? name : "HEAD", hex);
		myvcs_checkout_commit(hex);
		myvcs_head_write(hex);
		fprintf(stderr, "HEAD is now at %.7s\n", hex);
	} else {
		if (!myvcs_branch_name_valid(name)) {
			fprintf(stderr, "fatal: '%s' is not a valid branch name\n", name);
			exit(FAILURE_EXIT_CODE);
		}

		const char* current = myvcs_branch_name_from_path(head_ref);
		if (has_head && current != NULL && strcmp(current, name) == 0) {
			fprintf(stderr, "Already on '%s'\n", name);
			free(head_ref);
			return;
		}

		myvcs_database_path(ref_path, "refs/heads/%s", name);
		if (!myvcs_follow_ref(ref_path, hex, 0, NULL)) {
			if (myvcs_resolve(name, hex)) {
				fprintf(stderr, "fatal: '%s' is not a branch, use --detach to switch to a commit\n", name);
			} else {
				fprintf(stderr, "fatal: branch '%s' not found\n", name);
			}
			exit(FAILURE_EXIT_CODE);
		}

		myvcs_checkout_commit(hex);
		myvcs_head_write_branch(name);
		fprintf(stderr, "Switched to branch '%s'\n", name);
	}

	free(head_ref);
}

void myvcs_status(Args* args) {
	const char* arg;
	bool is_short = false;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (strcmp(arg, "-s") == 0 || strcmp(arg, "--short") == 0) {
			is_short = true;
		} else {
			fprintf(stderr, "error: unsupported argument '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		}
	}

	char head_hex[41];
	char* head_ref = NULL;
	const bool has_head = myvcs_head_commit(head_hex, &head_ref);

	// Before the first commit HEAD is just an empty tree
	TreeEntryList head = {0};
	myvcs_head_tree(&head);


	const Index index = myvcs_index_read();
	struct stat index_stat = {0};
	char index_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(index_path, "index");
	stat(index_path, &index_stat);

	// Both lists are sorted by path, so they can be walked together
	ARRAY(StatusEntry) changes = {0};
	size_t staged_count = 0;
	size_t unstaged_count = 0;
	size_t h = 0;
	size_t i = 0;
	while (h < head.length || i < index.count) {
		int order;
		if (h == head.length) order = 1;
		else if (i == index.count) order = -1;
		else order = strcmp(head.data[h].path, index.entries[i].path);

		StatusEntry change = {' ', ' ', NULL};
		if (order < 0) { // Only in HEAD
			change.staged = 'D';
			change.path = head.data[h++].path;
		} else {
			const IndexEntry* entry = &index.entries[i++];
			change.path = entry->path;
			change.unstaged = myvcs_worktree_compare(entry, &index_stat);

			if (order > 0) { // Only in index
				change.staged = 'A';
			} else {
				const TreeEntry* old = &head.data[h++];
				if (old->mode != entry->mode || memcmp(old->hash, entry->hash, 20) != 0) change.staged = 'M';
			}
		}

		if (change.staged != ' ') staged_count++;
		if (change.unstaged != ' ') unstaged_count++;
		if (change.staged != ' ' || change.unstaged != ' ') array_append(&changes, change);
	}

	StringList untracked = {0};
	myvcs_untracked_collect(&index, "", &untracked);
	if (untracked.length > 0) qsort(untracked.data, untracked.length, sizeof(char*), myvcs_branch_name_compare);

	if (is_short) {
		for (size_t j = 0; j < changes.length; j++) {
			const StatusEntry* change = &changes.data[j];
			fprintf(stdout, "%c%c %s\n", change->staged, change->unstaged, change->path);
		}
		for (size_t j = 0; j < untracked.length; j++) {
			fprintf(stdout, "?? %s\n", untracked.data[j]);
		}
	} else {
		char heads[DATABASE_PATH_LENGTH];
		myvcs_database_path(heads, "refs/heads/");
		if (head_ref == NULL) {
			fprintf(stdout, "HEAD detached at %.7s\n", head_hex);
		} else if (strncmp(head_ref, heads, strlen(heads)) == 0) {
			fprintf(stdout, "On branch %s\n", head_ref + strlen(heads));
		}
		if (!has_head) fprintf(stdout, "\nNo commits yet\n");

		if (staged_count > 0) {
			fprintf(stdout, "\nChanges to be committed:\n");
			for (size_t j = 0; j < changes.length; j++) {
				const StatusEntry* change = &changes.data[j];
				if (change->staged == ' ') continue;
				const char* label = change->staged == 'A' ? "new file:" : change->staged == 'D' ? "deleted:" : "modified:";
				fprintf(stdout, "\t%-11s %s\n", label, change->path);
			}
		}

		if (unstaged_count > 0) {
			fprintf(stdout, "\nChanges not staged for commit:\n");
			for (size_t j = 0; j < changes.length; j++) {
				const StatusEntry* change = &changes.data[j];
				if (change->unstaged == ' ') continue;
				fprintf(stdout, "\t%-11s %s\n", change->unstaged == 'D' ? "deleted:" : "modified:", change->path);
			}
		}

		if (untracked.length > 0) {
			fprintf(stdout, "\nUntracked files:\n");
			for (size_t j = 0; j < untracked.length; j++) {
				fprintf(stdout, "\t%s\n", untracked.data[j]);
			}
		}

		if (staged_count == 0) {
			if (unstaged_count > 0) fprintf(stdout, "\nno changes added to commit\n");
			else if (untracked.length > 0) fprintf(stdout, "\nnothing added to commit but untracked files present\n");
			else if (!has_head) fprintf(stdout, "\nnothing to commit\n");
			else fprintf(stdout, "nothing to commit, working tree clean\n");
		}
	}

	for (size_t j = 0; j < untracked.length; j++) free(untracked.data[j]);
	array_free(&untracked);
	array_free(&changes);
	for (size_t j = 0; j < head.length; j++) free(head.data[j].path);
	array_free(&head);
	free(head_ref);
}

void myvcs_commit_tree(Args* args) {
	const char* arg;
	const char* tree = NULL;
	const char* message = NULL;
	HexList parents = {0};

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			if (strcmp(arg, "-m") == 0) {
				if (message != NULL) {
					fprintf(stderr, "error: message already provided\n");
					exit(FAILURE_EXIT_CODE);
				}
				message = args_next(args);
			} else if (strcmp(arg, "-p") == 0) { // Repeated for merge commits
				const char* rev = args_next(args);
				if (rev == NULL) {
					fprintf(stderr, "error: parent not provided\n");
					exit(FAILURE_EXIT_CODE);
				}

				Hex parent;
				if (!myvcs_resolve(rev, parent.hex) || !myvcs_object_exists(parent.hex)) {
					fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
					exit(FAILURE_EXIT_CODE);
				}
				myvcs_peel_tag(parent.hex);
				myvcs_object_expect_type(parent.hex, "commit");
				array_append(&parents, parent);
			} else {
				fprintf(stderr, "error: unsupported flag '%s'\n", arg);
				exit(FAILURE_EXIT_CODE);
			}
			continue;
		}

		if (tree == NULL) {
			tree = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (tree == NULL) {
		fprintf(stderr, "error: tree not provided\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (message == NULL) {
		fprintf(stderr, "error: commit requires a message\n");
		exit(FAILURE_EXIT_CODE);
	}

	char tree_hex[41];
	if (!myvcs_resolve(tree, tree_hex) || !myvcs_object_exists(tree_hex)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", tree);
		exit(FAILURE_EXIT_CODE);
	}
	myvcs_object_expect_type(tree_hex, "tree");

	// Only the object is created, no branch moves
	char commit_hex[41];
	myvcs_commit_object_create(tree_hex, parents, message, commit_hex);
	fprintf(stdout, "%s\n", commit_hex);

	array_free(&parents);
}

void myvcs_update_ref(Args* args) {
	const char* arg;
	const char* ref = NULL;
	const char* rev = NULL;

	// Argument parsing
	while ((arg = args_next(args)) != NULL) {
		if (arg[0] == '-') {
			fprintf(stderr, "error: unsupported flag '%s'\n", arg);
			exit(FAILURE_EXIT_CODE);
		}

		if (ref == NULL) {
			ref = arg;
		} else if (rev == NULL) {
			rev = arg;
		} else {
			fprintf(stderr, "error: too many arguments\n");
			exit(FAILURE_EXIT_CODE);
		}
	}

	if (ref == NULL || rev == NULL) {
		fprintf(stderr, "error: ref and new value are required\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (!folder_exists(myvcs_database_directory())) {
		fprintf(stderr, "error: not a repository\n");
		exit(FAILURE_EXIT_CODE);
	}

	// Anything else could overwrite files such as the index
	if (strcmp(ref, "HEAD") != 0 && (strncmp(ref, "refs/", 5) != 0 || !myvcs_branch_name_valid(ref))) {
		fprintf(stderr, "fatal: '%s' is not a valid ref, expected HEAD or refs/...\n", ref);
		exit(FAILURE_EXIT_CODE);
	}

	char hex[41];
	if (!myvcs_resolve(rev, hex) || !myvcs_object_exists(hex)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", rev);
		exit(FAILURE_EXIT_CODE);
	}

	// HEAD usually points to a branch, in that case the branch is what gets updated
	char ref_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(ref_path, "%s", ref);

	char old_hex[41];
	char* final_ref = NULL;
	if (!myvcs_follow_ref(ref_path, old_hex, 0, &final_ref) && file_exists(final_ref)) {
		fprintf(stderr, "error: corrupted ref '%s'\n", final_ref);
		exit(FAILURE_EXIT_CODE);
	}

	// Branches and HEAD can only hold commits
	const char* final_name = final_ref + strlen(myvcs_database_directory()) + 1;
	if (strcmp(final_name, "HEAD") == 0 || strncmp(final_name, "refs/heads/", 11) == 0) {
		myvcs_object_expect_type(hex, "commit");
	}

	myvcs_ref_write(final_ref, hex);
	free(final_ref);
}

// Helpers

// Path of the repository folder
const char* myvcs_database_directory(void) {
	const char* val = getenv("MYVCS_DIR");
	if (val != NULL && val[0] != '\0') {
		return val;
	}
	return DEFAULT_DATABASE_DIRECTORY;
}

// Writes "<database directory>/<formatted path>" to out, which must hold DATABASE_PATH_LENGTH bytes
void myvcs_database_path(char out[DATABASE_PATH_LENGTH], const char* format, ...) {
	const int prefix = snprintf(out, DATABASE_PATH_LENGTH, "%s/", myvcs_database_directory());

	int n = 0;
	if (prefix < DATABASE_PATH_LENGTH) {
		va_list list;
		va_start(list, format);
		n = vsnprintf(out + prefix, DATABASE_PATH_LENGTH - prefix, format, list);
		va_end(list);
	}

	if (prefix + n >= DATABASE_PATH_LENGTH) {
		fprintf(stderr, "error: path too long in '%s'\n", myvcs_database_directory());
		exit(FAILURE_EXIT_CODE);
	}
}

// Compares the folders themselves, because the same folder can be written in different ways
bool myvcs_is_database_directory(const char* path) {
	struct stat a, b;
	return stat(path, &a) == 0 && stat(myvcs_database_directory(), &b) == 0 &&
	       a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// True if any folder in path is the database directory
bool myvcs_path_in_database(const char* path) {
	char* copy = strdup(path);
	assert(copy != NULL);

	bool inside = myvcs_is_database_directory(copy);
	for (char* p = copy; *p != '\0' && !inside; p++) {
		if (*p == '/' && p != copy) {
			*p = '\0';
			inside = myvcs_is_database_directory(copy);
			*p = '/';
		}
	}

	free(copy);
	return inside;
}

// Cleans a path given by the user, an empty path means the whole repository
char* myvcs_path_clean(const char* path) {
	char* clean = normalise_path(path);
	if (clean == NULL) {
		fprintf(stderr, "error: could not normalise path '%s'\n", path);
		exit(FAILURE_EXIT_CODE);
	}

	if (clean[0] == '/') {
		fprintf(stderr, "error: absolute paths are not supported\n");
		exit(FAILURE_EXIT_CODE);
	}

	const size_t length = strlen(clean);
	if (length > 1 && clean[length-1] == '/') clean[length-1] = '\0';
	if (strcmp(clean, ".") == 0) clean[0] = '\0';
	return clean;
}

Object myvcs_object_load(const char hex[41]) {
	char path[DATABASE_PATH_LENGTH];
	myvcs_database_path(path, "objects/%c%c/%s", hex[0], hex[1], hex+2);

	Buffer compressed = buffer_from_file(path);
	Buffer uncompressed = zlib_uncompress(compressed.size, compressed.data);
	free(compressed.data);

	uint8_t* header_end = memchr(uncompressed.data, '\0', uncompressed.size);
	if (header_end == NULL) {
		fprintf(stderr, "error: corrupted object\n");
		exit(FAILURE_EXIT_CODE);
	}
	size_t header_size = header_end - (uint8_t *)uncompressed.data;

	char* header = uncompressed.data;
	uint8_t* content = uncompressed.data + header_size + 1;
	size_t content_len = uncompressed.size - header_size - 1;

	char* space = memchr(header, ' ', header_size);
	if (space == NULL) {
		fprintf(stderr, "error: corrupted header\n");
		exit(FAILURE_EXIT_CODE);
	}

	size_t declared = strtoull(space + 1, NULL, 10);
	if (declared != content_len) {
		fprintf(stderr, "error: corrupt object (size mismatch)\n");
		exit(FAILURE_EXIT_CODE);
	}

	char* type = strndup(header, space - header);
	return (Object) {
		type, content_len, content, uncompressed.data
	};
}

Object myvcs_object_create_from_file(const char* type, const char* file_path) {
	struct stat file_stat;
	if (stat(file_path, &file_stat) != 0) {
		fprintf(stderr, "error: file '%s' does not exist\n", file_path);
		exit(FAILURE_EXIT_CODE);
	}

	FILE *f = fopen(file_path, "rb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open '%s' for reading\n", file_path);
		exit(FAILURE_EXIT_CODE);
	}

	size_t content_size = file_stat.st_size;
	size_t header_size = snprintf(NULL, 0, "%s %zu", type, content_size) + 1;

	size_t object_size = header_size + content_size;
	uint8_t *object_data = malloc(object_size);
	assert(object_data != NULL);

	snprintf((char*)object_data, header_size, "%s %zu", type, content_size);
	if (fread(object_data + header_size, 1, content_size, f) != content_size) {
		fprintf(stderr, "error: could not read entire file '%s'\n", file_path);
		exit(FAILURE_EXIT_CODE);
	}
	fclose(f);

	return (Object) {
		type, object_size, object_data, object_data
	};
}

void myvcs_object_write(const char hex[41], Object object) {
	if (!folder_exists(myvcs_database_directory())) {
		fprintf(stderr, "error: not a repository\n");
		exit(FAILURE_EXIT_CODE);
	}

	char path[DATABASE_PATH_LENGTH];
	myvcs_database_path(path, "objects");
	if (!folder_exists(path)) {
		fprintf(stderr, "error: corrupted repository\n");
		exit(FAILURE_EXIT_CODE);
	}

	myvcs_database_path(path, "objects/%c%c", hex[0], hex[1]);
	mkdir(path, 0777);

	myvcs_database_path(path, "objects/%c%c/%s", hex[0], hex[1], hex+2);

	if (!file_exists(path)) {
		Buffer compressed = zlib_compress(object.size, object.data);

		FILE *f = fopen(path, "wb");
		if (f == NULL) {
			fprintf(stderr, "error: could not open %s\n", path);
			exit(FAILURE_EXIT_CODE);
		}
		fwrite(compressed.data, compressed.size, 1, f);
		fclose(f);

		free(compressed.data);

		chmod(path, 0444); // Read only objects
	}
}

bool myvcs_object_check_type(const char* type) {
	return type != NULL && (
	           strcmp(type, "blob") == 0 ||
	           strcmp(type, "tree") == 0 ||
	           strcmp(type, "commit") == 0 ||
	           strcmp(type, "tag") == 0
	       );
}

Index myvcs_index_read(void) {
	char path[DATABASE_PATH_LENGTH];
	myvcs_database_path(path, "index");

	if (!file_exists(path)) {
		return EMPTY_INDEX;
	}

	FILE* f = fopen(path, "rb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open %s\n", path);
		exit(FAILURE_EXIT_CODE);
	}

	char signature[4];
	fread(signature, 1, 4, f);

	if (strncmp(signature, "DIRC", 4) != 0) {
		fprintf(stderr, "error: corrupted index\n");
		exit(FAILURE_EXIT_CODE);
	}

	Index index = {0};

	uint32_t version;
	fread(&version, 4, 1, f);
	index.version = ntohl(version);

	if (index.version != 2) {
		fprintf(stderr, "error: unsupported index version\n");
		exit(FAILURE_EXIT_CODE);
	}

	uint32_t count;
	fread(&count, 4, 1, f);
	index.count = ntohl(count);

	index.capacity = index.count;
	index.entries = malloc(index.count * sizeof(IndexEntry));

	for (uint32_t i = 0; i < index.count; i++) {
		uint32_t ctime_s, ctime_ns;
		fread(&ctime_s, 4, 1, f);
		index.entries[i].ctime_s = ntohl(ctime_s);

		fread(&ctime_ns, 4, 1, f);
		index.entries[i].ctime_ns = ntohl(ctime_ns);

		uint32_t mtime_s, mtime_ns;
		fread(&mtime_s, 4, 1, f);
		index.entries[i].mtime_s = ntohl(mtime_s);

		fread(&mtime_ns, 4, 1, f);
		index.entries[i].mtime_ns = ntohl(mtime_ns);

		uint32_t dev, ino, mode, uid, gid;
		fread(&dev, 4, 1, f);
		index.entries[i].dev = ntohl(dev);

		fread(&ino, 4, 1, f);
		index.entries[i].ino = ntohl(ino);

		fread(&mode, 4, 1, f);
		index.entries[i].mode = ntohl(mode);

		fread(&uid, 4, 1, f);
		index.entries[i].uid = ntohl(uid);

		fread(&gid, 4, 1, f);
		index.entries[i].gid = ntohl(gid);

		uint32_t file_size;
		fread(&file_size, 4, 1, f);
		index.entries[i].file_size = ntohl(file_size);

		fread(index.entries[i].hash, 20, 1, f);

		uint16_t flags;
		fread(&flags, 2, 1, f);
		index.entries[i].flags = ntohs(flags);

		size_t path_length = index.entries[i].flags & 0x0FFF;
		if (path_length == 0xFFF) {
			fprintf(stderr, "error: path length is too large\n");
			exit(FAILURE_EXIT_CODE);
		}

		char* file_path = malloc(path_length+1);
		fread(file_path, path_length, 1, f);
		file_path[path_length] = '\0';

		index.entries[i].path = file_path;

		// Padding
		size_t entry_size = (62 + path_length + 8) & ~(size_t)7;
		size_t padding    = entry_size - 62 - path_length;


		fseek(f, (long)padding, SEEK_CUR);
	}

	// Reading hash
	fread(index.hash, 20, 1, f);
	fclose(f);

	char hex[41];
	hash_to_string(index.hash, hex);

	// TODO: verify checksum

	return index;
}

// Saves the file as a blob and records it in the index
void myvcs_index_add_file(Index* index, const char* path) {
	// Before reading the content, if the file changes in between status will notice it
	struct stat file_stat;
	if (stat(path, &file_stat) != 0) {
		fprintf(stderr, "error: file '%s' does not exist\n", path);
		exit(FAILURE_EXIT_CODE);
	}

	const Object object = myvcs_object_create_from_file("blob", path);

	uint8_t hash[20];
	sha1(object.size, object.data, hash);

	char hex[41];
	hash_to_string(hash, hex);
	myvcs_object_write(hex, object);
	free(object.base);

	myvcs_index_add(index, myvcs_index_entry_create(path, &file_stat, hash));
}

// The entry gets its own copy of path
IndexEntry myvcs_index_entry_create(const char* path, const struct stat* file_stat, const uint8_t hash[20]) {
	IndexEntry entry = {0};
	memcpy(entry.hash, hash, 20);

	entry.ctime_s = file_stat->st_ctimespec.tv_sec;
	entry.ctime_ns = file_stat->st_ctimespec.tv_nsec;
	entry.mtime_s = file_stat->st_mtimespec.tv_sec;
	entry.mtime_ns = file_stat->st_mtimespec.tv_nsec;

	entry.mode = mode_from_state(file_stat->st_mode);
	entry.dev = file_stat->st_dev;
	entry.ino = file_stat->st_ino;
	entry.uid = file_stat->st_uid;
	entry.gid = file_stat->st_gid;
	entry.file_size = file_stat->st_size;

	entry.path = strdup(path);
	assert(entry.path != NULL);
	return entry;
}

// Adds every file in the folder and its subfolders, "" is the whole repository
void myvcs_index_add_folder(Index* index, const char* folder) {
	DIR* d = opendir(folder[0] == '\0' ? "." : folder);
	if (d == NULL) {
		fprintf(stderr, "error: could not open folder '%s'\n", folder);
		exit(FAILURE_EXIT_CODE);
	}

	struct dirent* dir_entry;
	while ((dir_entry = readdir(d)) != NULL) {
		const char* name = dir_entry->d_name;
		if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
		if (strcmp(name, DEFAULT_DATABASE_DIRECTORY) == 0 || strcmp(name, ".git") == 0) continue;

		const size_t path_size = strlen(folder) + strlen(name) + 2; // room for '/' and NUL
		char* path = malloc(path_size);
		if (path == NULL) {
			fprintf(stderr, "error: out of memory\n");
			exit(FAILURE_EXIT_CODE);
		}
		snprintf(path, path_size, "%s%s%s", folder, folder[0] == '\0' ? "" : "/", name);

		struct stat file_stat;
		if (lstat(path, &file_stat) != 0) {
			fprintf(stderr, "error: could not read '%s'\n", path);
			exit(FAILURE_EXIT_CODE);
		}

		if (S_ISDIR(file_stat.st_mode)) {
			if (!myvcs_is_database_directory(path)) myvcs_index_add_folder(index, path);
		} else if (S_ISREG(file_stat.st_mode)) {
			myvcs_index_add_file(index, path);
		} else if (S_ISLNK(file_stat.st_mode)) {
			// Following links could loop forever
			fprintf(stderr, "warning: skipping symlink '%s'\n", path);
		}

		free(path);
	}

	closedir(d);
}

void myvcs_index_remove_range(Index* index, size_t start, size_t count) {
	if (count == 0) return;
	for (size_t i = start; i < start + count; i++) free((void*)index->entries[i].path);
	memmove(index->entries + start, index->entries + start + count, (index->count - start - count) * sizeof(IndexEntry));
	index->count -= count;
}

// Removes entries at path or inside it that are not files on the disk anymore, returns how many
size_t myvcs_index_remove_missing(Index* index, const char* path) {
	const size_t length = strlen(path);
	size_t kept = 0;

	for (size_t i = 0; i < index->count; i++) {
		const IndexEntry entry = index->entries[i];
		const bool inside = length == 0 || (strncmp(entry.path, path, length) == 0 &&
		                                    (entry.path[length] == '\0' || entry.path[length] == '/'));
		if (inside && !file_exists(entry.path)) {
			free((void*)entry.path);
		} else {
			index->entries[kept++] = entry;
		}
	}

	const size_t removed = index->count - kept;
	index->count = kept;
	return removed;
}

// Adds or replaces an entry, the index stays sorted by path
void myvcs_index_add(Index* index, IndexEntry entry) {
	// "a" can't be a file and a folder at the same time, so adding "a/b" removes "a" ...
	char* path = strdup(entry.path);
	assert(path != NULL);
	for (char* p = path; *p != '\0'; p++) {
		if (*p != '/') continue;
		*p = '\0';
		const size_t parent = myvcs_index_lower_bound(index, path);
		if (parent < index->count && strcmp(index->entries[parent].path, path) == 0) {
			myvcs_index_remove_range(index, parent, 1);
		}
		*p = '/';
	}
	free(path);

	// ... and adding "a" removes everything inside "a/"
	const size_t folder_size = strlen(entry.path) + 2;
	char* folder = malloc(folder_size);
	assert(folder != NULL);
	snprintf(folder, folder_size, "%s/", entry.path);
	const size_t start = myvcs_index_lower_bound(index, folder);
	size_t end = start;
	while (end < index->count && strncmp(index->entries[end].path, folder, folder_size - 1) == 0) end++;
	myvcs_index_remove_range(index, start, end - start);
	free(folder);

	const size_t pos = myvcs_index_lower_bound(index, entry.path);
	if (pos < index->count && strcmp(index->entries[pos].path, entry.path) == 0) {
		free((void*)index->entries[pos].path);
		index->entries[pos] = entry;
		return;
	}

	if (index->capacity < index->count + 1) {
		size_t new_capacity = (index->capacity == 0) ? 1 : index->capacity*2;
		IndexEntry* entries = realloc(index->entries, new_capacity*sizeof(IndexEntry));
		assert(entries != NULL);
		index->entries = entries;
		index->capacity = new_capacity;
	}

	memmove(index->entries + pos + 1, index->entries + pos, (index->count - pos) * sizeof(IndexEntry));
	index->entries[pos] = entry;
	index->count++;
}

int myvcs_index_entry_compare(const void* a, const void* b) {
	const IndexEntry* entry1 = a;
	const IndexEntry* entry2 = b;
	return strcmp(entry1->path, entry2->path);
}

void myvcs_index_write(Index index) {
	// Sort paths
	qsort(index.entries, index.count, sizeof(IndexEntry), myvcs_index_entry_compare);

	size_t buffer_cap = 12 + 20;
	for (uint32_t i = 0; i < index.count; i++)
		buffer_cap += (62 + strlen(index.entries[i].path) + 8) & ~(size_t)7;

	uint8_t* write_buffer = malloc(buffer_cap);

	char index_path[DATABASE_PATH_LENGTH];
	char lock_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(index_path, "index");
	myvcs_database_path(lock_path, "index.lock");

	FILE* f = fopen(lock_path, "wb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open %s\n", lock_path);
		exit(FAILURE_EXIT_CODE);
	}

	size_t offset = 0;

	// Signature
	memcpy(write_buffer + offset, "DIRC", 4);
	offset += 4;

	uint32_t version = htonl(index.version);
	memcpy(write_buffer + offset, &version, 4);
	offset += 4;

	uint32_t count = htonl(index.count);
	memcpy(write_buffer + offset, &count, 4);
	offset += 4;

	for (uint32_t i = 0; i < index.count; i++) {
		IndexEntry entry = index.entries[i];

		uint32_t ctime_s = htonl(entry.ctime_s);
		memcpy(write_buffer + offset, &ctime_s, 4);
		offset += 4;

		uint32_t ctime_ns = htonl(entry.ctime_ns);
		memcpy(write_buffer + offset, &ctime_ns, 4);
		offset += 4;

		uint32_t mtime_s = htonl(entry.mtime_s);
		memcpy(write_buffer + offset, &mtime_s, 4);
		offset += 4;

		uint32_t mtime_ns = htonl(entry.mtime_ns);
		memcpy(write_buffer + offset, &mtime_ns, 4);
		offset += 4;

		uint32_t dev = htonl(entry.dev);
		memcpy(write_buffer + offset, &dev, 4);
		offset += 4;

		uint32_t ino = htonl(entry.ino);
		memcpy(write_buffer + offset, &ino, 4);
		offset += 4;

		uint32_t mode = htonl(entry.mode);
		memcpy(write_buffer + offset, &mode, 4);
		offset += 4;

		uint32_t uid = htonl(entry.uid);
		memcpy(write_buffer + offset, &uid, 4);
		offset += 4;

		uint32_t gid = htonl(entry.gid);
		memcpy(write_buffer + offset, &gid, 4);
		offset += 4;

		uint32_t file_size = htonl(entry.file_size);
		memcpy(write_buffer + offset, &file_size, 4);
		offset += 4;

		memcpy(write_buffer + offset, index.entries[i].hash, 20);
		offset += 20;

		size_t path_length = strlen(entry.path);
		if (path_length >= 0xFFF) {
			fprintf(stderr, "error: path too long\n");
			exit(FAILURE_EXIT_CODE);
		}

		uint16_t flags = htons((entry.flags & 0xF000) | path_length);
		memcpy(write_buffer + offset, &flags, 2);
		offset += 2;

		memcpy(write_buffer + offset, entry.path, path_length);
		offset += path_length;

		// Padding
		size_t entry_size = (62 + path_length + 8) & ~(size_t)7;
		size_t padding    = entry_size - 62 - path_length;

		memcpy(write_buffer + offset, &zeroes, padding);
		offset += padding;
	}

	// Checksum
	uint8_t hash[20];
	sha1(offset, write_buffer, hash);
	memcpy(write_buffer+offset, hash, 20);
	offset += 20;

	assert(offset == buffer_cap);

	if (fwrite(write_buffer, 1, offset, f) != offset || fclose(f) != 0) {
		fprintf(stderr, "error: failed writing index\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (rename(lock_path, index_path) != 0) {
		fprintf(stderr, "error: could not update index\n");
		exit(FAILURE_EXIT_CODE);
	}

	free(write_buffer);
}

// Compares a file on disk with its index entry: ' ' unchanged, 'M' modified, 'D' deleted
char myvcs_worktree_compare(const IndexEntry* entry, const struct stat* index_stat) {
	struct stat file_stat;
	if (stat(entry->path, &file_stat) != 0 || !S_ISREG(file_stat.st_mode)) return 'D';

	if (mode_from_state(file_stat.st_mode) != entry->mode) return 'M';

	const uint32_t mtime_s = file_stat.st_mtimespec.tv_sec;
	const uint32_t mtime_ns = file_stat.st_mtimespec.tv_nsec;
	const uint32_t index_s = index_stat->st_mtimespec.tv_sec;
	const uint32_t index_ns = index_stat->st_mtimespec.tv_nsec;

	const bool same_stat = entry->file_size == (uint32_t)file_stat.st_size &&
	                       entry->mtime_s == mtime_s && entry->mtime_ns == mtime_ns &&
	                       entry->ctime_s == (uint32_t)file_stat.st_ctimespec.tv_sec &&
	                       entry->ctime_ns == (uint32_t)file_stat.st_ctimespec.tv_nsec;

	// A file edited right after "add" can keep the same size and timestamp,
	// so timestamps are only trusted for files older than the index
	const bool older_than_index = mtime_s < index_s || (mtime_s == index_s && mtime_ns < index_ns);
	if (same_stat && older_than_index) return ' ';

	Object object = myvcs_object_create_from_file("blob", entry->path);
	uint8_t hash[20];
	sha1(object.size, object.data, hash);
	free(object.base);

	return memcmp(hash, entry->hash, 20) == 0 ? ' ' : 'M';
}

// Position of the first index entry whose path is >= path
size_t myvcs_index_lower_bound(const Index* index, const char* path) {
	size_t low = 0;
	size_t high = index->count;
	while (low < high) {
		const size_t mid = low + (high - low) / 2;
		if (strcmp(index->entries[mid].path, path) < 0) low = mid + 1;
		else high = mid;
	}
	return low;
}

// Appends files that are not in the index, dir is "" or ends with '/'
// A folder without any tracked file is reported once as "folder/"
void myvcs_untracked_collect(const Index* index, const char* dir, StringList* paths) {
	DIR* d = opendir(dir[0] == '\0' ? "." : dir);
	if (d == NULL) {
		fprintf(stderr, "warning: could not open folder '%s'\n", dir);
		return;
	}

	struct dirent* entry;
	while ((entry = readdir(d)) != NULL) {
		const char* name = entry->d_name;
		if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
		if (strcmp(name, DEFAULT_DATABASE_DIRECTORY) == 0 || strcmp(name, ".git") == 0) continue;

		const size_t path_size = strlen(dir) + strlen(name) + 2; // room for '/' and NUL
		char* path = malloc(path_size);
		if (path == NULL) {
			fprintf(stderr, "error: out of memory\n");
			exit(FAILURE_EXIT_CODE);
		}
		snprintf(path, path_size, "%s%s", dir, name);

		struct stat file_stat;
		if (lstat(path, &file_stat) != 0) {
			free(path);
			continue;
		}

		if (S_ISDIR(file_stat.st_mode)) {
			if (myvcs_is_database_directory(path)) {
				free(path);
				continue;
			}

			strcat(path, "/");
			const size_t pos = myvcs_index_lower_bound(index, path);
			const bool has_tracked = pos < index->count && strncmp(index->entries[pos].path, path, strlen(path)) == 0;

			if (has_tracked) {
				myvcs_untracked_collect(index, path, paths);
			} else {
				// Empty folders are not reported
				StringList inside = {0};
				myvcs_untracked_collect(index, path, &inside);
				const bool has_files = inside.length > 0;
				for (size_t i = 0; i < inside.length; i++) free(inside.data[i]);
				array_free(&inside);

				if (has_files) {
					array_append(paths, path);
					continue; // the list owns path now
				}
			}
		} else if (S_ISREG(file_stat.st_mode) || S_ISLNK(file_stat.st_mode)) {
			const size_t pos = myvcs_index_lower_bound(index, path);
			if (pos == index->count || strcmp(index->entries[pos].path, path) != 0) {
				array_append(paths, path);
				continue; // the list owns path now
			}
		}

		free(path);
	}

	closedir(d);
}

// Deletes a file from the disk and the parent folders that become empty
void myvcs_worktree_remove(const char* path) {
	struct stat file_stat;
	const bool exists = lstat(path, &file_stat) == 0;
	if (exists && !file_exists(path)) return; // replaced by something that is not tracked

	// If the file is already gone its empty folders still have to be removed
	if (exists && unlink(path) != 0) {
		fprintf(stderr, "error: could not delete '%s'\n", path);
		exit(FAILURE_EXIT_CODE);
	}

	char* folder = strdup(path);
	assert(folder != NULL);

	char* slash;
	while ((slash = strrchr(folder, '/')) != NULL) {
		*slash = '\0';
		if (rmdir(folder) != 0) break; // not empty
	}

	free(folder);
}

// Resolves a name to a commit, tags are followed
void myvcs_resolve_commit(const char* name, char out[41]) {
	if (!myvcs_resolve(name, out) || !myvcs_object_exists(out)) {
		fprintf(stderr, "fatal: Not a valid object name %s\n", name);
		exit(FAILURE_EXIT_CODE);
	}
	myvcs_peel_tag(out);
	myvcs_object_expect_type(out, "commit");
}

// Trees can come from anywhere, so make sure a path stays inside the working directory
bool myvcs_worktree_path_valid(const char* path) {
	const char* part = path;
	while (true) {
		const size_t length = strcspn(part, "/");
		if (length == 0) return false;
		if (length == 1 && part[0] == '.') return false;
		if (length == 2 && strncmp(part, "..", 2) == 0) return false;
		if (length == 4 && strncasecmp(part, ".git", 4) == 0) return false;
		if (length == strlen(DEFAULT_DATABASE_DIRECTORY) && strncasecmp(part, DEFAULT_DATABASE_DIRECTORY, length) == 0) return false;
		if (part[length] == '\0') break;
		part += length + 1;
	}
	return !myvcs_path_in_database(path);
}

// True if every file inside the folder is an index entry marked as removed
static bool folder_only_has_removed(const Index* index, const bool* removed, const char* folder) {
	DIR* d = opendir(folder);
	if (d == NULL) return false;

	bool result = true;
	struct dirent* dir_entry;
	while (result && (dir_entry = readdir(d)) != NULL) {
		const char* name = dir_entry->d_name;
		if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

		const size_t path_size = strlen(folder) + strlen(name) + 2;
		char* path = malloc(path_size);
		assert(path != NULL);
		snprintf(path, path_size, "%s/%s", folder, name);

		struct stat file_stat;
		if (lstat(path, &file_stat) != 0) {
			result = false;
		} else if (S_ISDIR(file_stat.st_mode)) {
			result = folder_only_has_removed(index, removed, path);
		} else {
			const size_t pos = myvcs_index_lower_bound(index, path);
			result = pos < index->count && strcmp(index->entries[pos].path, path) == 0 && removed[pos];
		}
		free(path);
	}

	closedir(d);
	return result;
}

// True if a file can be written to path once the removed entries are gone, without losing anything
bool myvcs_worktree_can_write(const Index* index, const bool* removed, const char* path) {
	char* copy = strdup(path);
	assert(copy != NULL);
	struct stat file_stat;
	bool result = true;
	bool parent_missing = false;

	// Every parent has to be a folder, or a file that is about to be removed
	for (char* p = copy; *p != '\0' && result; p++) {
		if (*p != '/') continue;
		*p = '\0';
		const size_t pos = myvcs_index_lower_bound(index, copy);
		const bool tracked = pos < index->count && strcmp(index->entries[pos].path, copy) == 0;

		if (tracked && !removed[pos]) {
			result = false;
		} else if (!parent_missing) {
			if (lstat(copy, &file_stat) != 0) {
				parent_missing = true;
			} else if (!S_ISDIR(file_stat.st_mode)) {
				parent_missing = true;
				result = tracked;
			}
		}
		*p = '/';
	}

	// Nothing that stays in the index can be inside path
	const size_t folder_size = strlen(path) + 2;
	char* folder = malloc(folder_size);
	assert(folder != NULL);
	snprintf(folder, folder_size, "%s/", path);
	for (size_t i = myvcs_index_lower_bound(index, folder); i < index->count && result; i++) {
		if (strncmp(index->entries[i].path, folder, folder_size - 1) != 0) break;
		if (!removed[i]) result = false;
	}
	free(folder);

	if (result && !parent_missing && lstat(path, &file_stat) == 0) {
		result = S_ISDIR(file_stat.st_mode) && folder_only_has_removed(index, removed, path);
	}

	free(copy);
	return result;
}

// True if one of the parents is not a real folder, for example a symlink to somewhere else
static bool parent_is_replaced(const char* path) {
	char* copy = strdup(path);
	assert(copy != NULL);
	bool replaced = false;
	for (char* p = copy; *p != '\0' && !replaced; p++) {
		if (*p != '/') continue;
		*p = '\0';
		struct stat file_stat;
		if (lstat(copy, &file_stat) != 0) break;
		replaced = !S_ISDIR(file_stat.st_mode);
		*p = '/';
	}
	free(copy);
	return replaced;
}

// Removes a folder that only has empty folders inside, rmdir refuses anything else
static void remove_empty_folder(const char* folder) {
	DIR* d = opendir(folder);
	if (d == NULL) return;

	struct dirent* dir_entry;
	while ((dir_entry = readdir(d)) != NULL) {
		const char* name = dir_entry->d_name;
		if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

		const size_t path_size = strlen(folder) + strlen(name) + 2;
		char* path = malloc(path_size);
		assert(path != NULL);
		snprintf(path, path_size, "%s/%s", folder, name);

		struct stat file_stat;
		if (lstat(path, &file_stat) == 0 && S_ISDIR(file_stat.st_mode)) remove_empty_folder(path);
		free(path);
	}

	closedir(d);
	rmdir(folder);
}

// Writes a blob to the disk, replaces the file if it exists
void myvcs_worktree_write(const TreeEntry* entry) {
	char hex[41];
	hash_to_string(entry->hash, hex);
	Object object = myvcs_object_load(hex);

	char* path = strdup(entry->path);
	assert(path != NULL);
	for (char* p = path; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(path, 0777); // EEXIST is fine
			*p = '/';
		}
	}
	free(path);

	struct stat file_stat;
	if (lstat(entry->path, &file_stat) == 0) {
		if (S_ISDIR(file_stat.st_mode)) remove_empty_folder(entry->path);
		else unlink(entry->path);
	}

	const int fd = open(entry->path, O_WRONLY | O_CREAT | O_EXCL, entry->mode == FILE_MODE_EXECUTABLE ? 0777 : 0666);
	FILE* f = fd < 0 ? NULL : fdopen(fd, "wb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open '%s' for writing\n", entry->path);
		exit(FAILURE_EXIT_CODE);
	}

	const bool written = fwrite(object.data, 1, object.size, f) == object.size;
	if (fclose(f) != 0 || !written) {
		fprintf(stderr, "error: could not write '%s'\n", entry->path);
		exit(FAILURE_EXIT_CODE);
	}

	free(object.base);
}

// Moves files and index from HEAD to another commit, HEAD itself is not changed
// Everything is checked first, on a conflict nothing is touched
void myvcs_checkout_commit(const char hex[41]) {
	Object object = myvcs_object_load(hex);
	CommitInfo commit;
	if (!myvcs_commit_parse(object, &commit)) {
		fprintf(stderr, "error: incomplete / corrupted commit %s\n", hex);
		exit(FAILURE_EXIT_CODE);
	}

	TreeEntryList head = {0};
	TreeEntryList target = {0};
	myvcs_head_tree(&head);
	myvcs_tree_flatten(commit.tree, "", &target);
	myvcs_commit_info_free(&commit);
	free(object.base);

	Index index = myvcs_index_read();
	struct stat index_stat = {0};
	char index_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(index_path, "index");
	stat(index_path, &index_stat);

	bool* removed = calloc(index.count + 1, sizeof(bool));
	assert(removed != NULL);
	ARRAY(const TreeEntry*) writes = {0};
	StringList conflicts = {0};

	// Both trees are sorted by path, so they can be walked together
	size_t h = 0;
	size_t t = 0;
	while (h < head.length || t < target.length) {
		int order;
		if (h == head.length) order = 1;
		else if (t == target.length) order = -1;
		else order = strcmp(head.data[h].path, target.data[t].path);

		const TreeEntry* old = order <= 0 ? &head.data[h++] : NULL;
		const TreeEntry* new = order >= 0 ? &target.data[t++] : NULL;
		if (old != NULL && new != NULL && tree_entry_equal(old, new->mode, new->hash)) continue; // same in both commits

		const char* path = old != NULL ? old->path : new->path;
		const size_t pos = myvcs_index_lower_bound(&index, path);
		const IndexEntry* entry = NULL;
		if (pos < index.count && strcmp(index.entries[pos].path, path) == 0) entry = &index.entries[pos];

		// The index is already at the target
		if (entry == NULL && new == NULL) continue;
		if (entry != NULL && new != NULL && tree_entry_equal(new, entry->mode, entry->hash)) continue;

		bool safe;
		if (entry == NULL) {
			safe = old == NULL; // otherwise its removal is staged
		} else {
			struct stat file_stat;
			const char change = myvcs_worktree_compare(entry, &index_stat);
			const bool missing = change == 'D' && lstat(path, &file_stat) != 0;
			safe = old != NULL && tree_entry_equal(old, entry->mode, entry->hash) && // nothing staged
			       (change == ' ' || missing) && !parent_is_replaced(path);
		}

		if (!safe) {
			array_append(&conflicts, (char*)path);
		} else if (new == NULL) {
			removed[pos] = true;
		} else {
			if (new->mode != FILE_MODE_REGULAR && new->mode != FILE_MODE_EXECUTABLE) {
				fprintf(stderr, "error: '%s' has an unsupported file type\n", path);
				exit(FAILURE_EXIT_CODE);
			}
			if (!myvcs_worktree_path_valid(path)) {
				fprintf(stderr, "error: invalid path '%s'\n", path);
				exit(FAILURE_EXIT_CODE);
			}
			char blob_hex[41];
			hash_to_string(new->hash, blob_hex);
			if (!myvcs_object_exists(blob_hex)) {
				fprintf(stderr, "error: missing object %s for '%s'\n", blob_hex, path);
				exit(FAILURE_EXIT_CODE);
			}
			array_append(&writes, new);
		}
	}

	// Files that are not on the disk yet must not overwrite anything
	for (size_t i = 0; i < writes.length; i++) {
		const char* path = writes.data[i]->path;
		const size_t pos = myvcs_index_lower_bound(&index, path);
		const bool tracked = pos < index.count && strcmp(index.entries[pos].path, path) == 0;
		if (tracked && file_exists(path)) continue; // checked above
		if (!myvcs_worktree_can_write(&index, removed, path)) array_append(&conflicts, (char*)path);
	}

	if (conflicts.length > 0) {
		fprintf(stderr, "error: these files have changes that would be lost:\n");
		for (size_t i = 0; i < conflicts.length; i++) fprintf(stderr, "\t%s\n", conflicts.data[i]);
		fprintf(stderr, "commit or move them before you switch\n");
		exit(FAILURE_EXIT_CODE);
	}

	// Removes go first, so that a file can become a folder
	size_t kept = 0;
	for (size_t i = 0; i < index.count; i++) {
		const IndexEntry entry = index.entries[i];
		if (removed[i]) {
			myvcs_worktree_remove(entry.path);
			free((void*)entry.path);
		} else {
			index.entries[kept++] = entry;
		}
	}
	index.count = kept;

	for (size_t i = 0; i < writes.length; i++) {
		const TreeEntry* entry = writes.data[i];
		myvcs_worktree_write(entry);

		struct stat file_stat;
		if (stat(entry->path, &file_stat) != 0) {
			fprintf(stderr, "error: could not read '%s'\n", entry->path);
			exit(FAILURE_EXIT_CODE);
		}
		myvcs_index_add(&index, myvcs_index_entry_create(entry->path, &file_stat, entry->hash));
	}

	if (kept > 0 || writes.length > 0 || file_exists(index_path)) myvcs_index_write(index);

	array_free(&conflicts);
	array_free(&writes);
	free(removed);
	for (size_t i = 0; i < head.length; i++) free(head.data[i].path);
	array_free(&head);
	for (size_t i = 0; i < target.length; i++) free(target.data[i].path);
	array_free(&target);
}

uint32_t mode_from_state(mode_t mode) {
	if (S_ISLNK(mode)) {
		return FILE_MODE_SYMLINK;
	}

	if (S_ISREG(mode)) {
		return (mode & S_IXUSR) ? FILE_MODE_EXECUTABLE : FILE_MODE_REGULAR;
	}

	if (S_ISDIR(mode)) {
		return FILE_MODE_DIRECTORY;
	}

	return 0;
}

TreeNode* myvcs_tree_build(Index index, size_t start, size_t end, size_t prefix_len) {
	TreeNode* root = malloc(sizeof(TreeNode));
	if (root == NULL) {
		fprintf(stderr, "error: could not allocate tree\n");
		return NULL;
	}
	memset(root, 0, sizeof(TreeNode));

	size_t tree_size = 0;
	size_t current = start;

	while (current < end) {
		const IndexEntry entry = index.entries[current];
		const char* path = entry.path + prefix_len;
		const char* slash = strchr(path, '/');

		if (slash == NULL) { // File in this directory
			TreeNode* leaf = malloc(sizeof(TreeNode));
			if (leaf == NULL) {
				fprintf(stderr, "error: could not allocate tree\n");
				return NULL;
			}
			memset(leaf, 0, sizeof(TreeNode));

			leaf->name = path;
			leaf->name_length = strlen(leaf->name);
			leaf->mode = entry.mode;
			memcpy(leaf->hash, entry.hash, 20);
			array_append(&root->children, leaf);

			tree_size += snprintf(NULL, 0, "%o %.*s", entry.mode, (int)leaf->name_length, leaf->name) + 1;
			tree_size += 20;

			current++;
		} else { // File subdirectory

			// Finding all files of this folder
			size_t dir_len = slash - path;
			size_t j = current+1;
			while (j < end) {
				const char* sub_entry = index.entries[j].path + prefix_len;
				if (strncmp(sub_entry, path, dir_len) != 0 || sub_entry[dir_len] != '/') break;
				j++;
			}

			TreeNode* child_tree = myvcs_tree_build(index, current, j, prefix_len + dir_len + 1);
			child_tree->name = path;
			child_tree->name_length = dir_len;
			child_tree->mode = FILE_MODE_DIRECTORY;
			array_append(&root->children, child_tree);

			tree_size += snprintf(NULL, 0, "%o %.*s", child_tree->mode, (int)child_tree->name_length, child_tree->name) + 1;
			tree_size += 20;

			current = j;
		}
	}
	root->size = tree_size;

	// Creating Tree Object
	size_t header_size = snprintf(NULL, 0, "tree %zu", tree_size);
	size_t object_size = header_size + tree_size + 1;

	uint8_t* object_data = malloc(object_size);
	if (object_data == NULL) {
		fprintf(stderr, "error: could not allocate buffer\n");
		exit(FAILURE_EXIT_CODE);
	}

	snprintf((char*)object_data, object_size,  "tree %zu", tree_size);

	size_t offset = header_size + 1;
	for (size_t i = 0; i < root->children.length; i++) {
		const TreeNode* node = root->children.data[i];
		size_t n = snprintf((char*)object_data + offset, object_size - offset, "%o %.*s", node->mode, (int)node->name_length, node->name);
		offset += n+1;
		memcpy(object_data + offset, node->hash, 20);
		offset += 20;
	}

	root->object = (Object) {
		"tree", object_size, object_data, object_data
	};

	sha1(object_size, object_data, root->hash);

	return root;
}

void myvcs_tree_write(TreeNode* root) {
	assert(root != NULL);

	char hex[41];
	hash_to_string(root->hash, hex);

	myvcs_object_write(hex, root->object);

	for (size_t i = 0; i < root->children.length; i++) {
		TreeNode* node = root->children.data[i];
		if (node->mode == FILE_MODE_DIRECTORY) myvcs_tree_write(node);
	}
}

void myvcs_tree_print(Object object, FILE* f) {
	assert(memcmp(object.type, "tree", 4) == 0);

	size_t offset = 0;
	while (offset < object.size) {
		const char* space = memchr(object.data + offset, ' ', object.size - offset);
		if (space == NULL) {
			fprintf(stderr, "error: corrupted object\n");
			exit(FAILURE_EXIT_CODE);
		}
		const uint32_t mode = strtoul((char*)object.data + offset, NULL, 8);

		const uint8_t* end = object.data + object.size;
		const char* name = space + 1;
		const char* nul = memchr(name, '\0', end - (uint8_t*)name);
		if (nul == NULL || (size_t)(end - ((uint8_t*)nul + 1)) < 20) {
			fprintf(stderr, "error: corrupted object\n");
			exit(FAILURE_EXIT_CODE);
		}

		const uint8_t* hash = (uint8_t*)nul + 1;
		char hex[41];
		hash_to_string(hash, hex);

		const char* type = (mode == FILE_MODE_DIRECTORY) ? "tree"
		                   : (mode == FILE_MODE_SUBMODULE) ? "commit" : "blob";
		fprintf(f, "%06o %s %s\t%.*s\n", mode, type, hex, (int)(nul - name), name);

		offset = (hash + 20) - object.data;
	}
}

// Appends every file under the tree, sorted by full path (same order as the index)
// Caller frees each path and the list
void myvcs_tree_flatten(const char hex[41], const char* prefix, TreeEntryList* entries) {
	Object object = myvcs_object_load(hex);
	if (strcmp(object.type, "tree") != 0) {
		fprintf(stderr, "error: object %s is a %s, not a tree\n", hex, object.type);
		exit(FAILURE_EXIT_CODE);
	}

	const uint8_t* cursor = object.data;
	const uint8_t* end = object.data + object.size;

	// Each entry is "<mode> <name>\0<20 byte hash>"
	while (cursor < end) {
		const uint8_t* space = memchr(cursor, ' ', end - cursor);
		const uint8_t* nul = space != NULL ? memchr(space, '\0', end - space) : NULL;
		if (nul == NULL || end - (nul + 1) < 20) {
			fprintf(stderr, "error: corrupted tree %s\n", hex);
			exit(FAILURE_EXIT_CODE);
		}

		const char* name = (const char*)space + 1;
		const size_t path_size = strlen(prefix) + strlen(name) + 2; // room for '/' and NUL
		char* path = malloc(path_size);
		if (path == NULL) {
			fprintf(stderr, "error: out of memory\n");
			exit(FAILURE_EXIT_CODE);
		}

		TreeEntry entry = {0};
		entry.mode = strtoul((const char*)cursor, NULL, 8);
		memcpy(entry.hash, nul + 1, 20);
		entry.path = path;

		if (entry.mode == FILE_MODE_DIRECTORY) {
			char sub_hex[41];
			hash_to_string(entry.hash, sub_hex);
			snprintf(path, path_size, "%s%s/", prefix, name);
			myvcs_tree_flatten(sub_hex, path, entries);
			free(path);
		} else {
			snprintf(path, path_size, "%s%s", prefix, name);
			array_append(entries, entry);
		}

		cursor = nul + 1 + 20;
	}

	free(object.base);
}

bool tree_entry_equal(const TreeEntry* entry, uint32_t mode, const uint8_t hash[20]) {
	return entry->mode == mode && memcmp(entry->hash, hash, 20) == 0;
}

// Files of the commit HEAD points to, the list stays empty before the first commit
void myvcs_head_tree(TreeEntryList* entries) {
	char hex[41];
	if (!myvcs_head_commit(hex, NULL)) return;

	Object object = myvcs_object_load(hex);
	CommitInfo commit;
	if (!myvcs_commit_parse(object, &commit)) {
		fprintf(stderr, "error: incomplete / corrupted commit %s\n", hex);
		exit(FAILURE_EXIT_CODE);
	}

	myvcs_tree_flatten(commit.tree, "", entries);
	myvcs_commit_info_free(&commit);
	free(object.base);
}

char* myvcs_author_name(void) {
	char* val = getenv("MYVCS_AUTHOR_NAME");
	if (val != NULL) {
		return val;
	}
	return getenv("GIT_AUTHOR_NAME");
}

char* myvcs_author_email(void) {
	char* val = getenv("MYVCS_AUTHOR_EMAIL");
	if (val != NULL) {
		return val;
	}
	return getenv("GIT_AUTHOR_EMAIL");
}

char* myvcs_committer_name(void) {
	char* val = getenv("MYVCS_COMMITTER_NAME");
	if (val != NULL) {
		return val;
	}
	return getenv("GIT_COMMITTER_NAME");
}

char* myvcs_committer_email(void) {
	char* val = getenv("MYVCS_COMMITTER_EMAIL");
	if (val != NULL) {
		return val;
	}
	return getenv("GIT_COMMITTER_EMAIL");
}

// Caller frees ref_path
bool myvcs_head_commit(char out[41], char** ref_path) {
	if (ref_path != NULL) *ref_path = NULL;

	char head_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(head_path, "HEAD");

	if (!file_exists(head_path)) {
		fprintf(stderr, "fatal: not a myvcs repository (missing %s)\n", head_path);
		exit(FAILURE_EXIT_CODE);
	}

	char* final_ref = NULL;
	const bool found = myvcs_follow_ref(head_path, out, 0, &final_ref);

	// Not found but the file exists: the ref is corrupt, not unborn
	if (!found && final_ref != NULL && file_exists(final_ref)) {
		fprintf(stderr, "error: corrupted ref '%s'\n", final_ref);
		exit(FAILURE_EXIT_CODE);
	}

	// Detached HEAD: HEAD itself holds the hash, so there is no branch to report
	if (final_ref != NULL && strcmp(final_ref, head_path) == 0) {
		free(final_ref);
		final_ref = NULL;
	}

	if (ref_path != NULL) *ref_path = final_ref;
	else free(final_ref);

	return found;
}

// This doesn't verify if the object pointed to by the hash are valid
bool myvcs_resolve(const char* name, char out[41]) {
    const size_t name_len = strlen(name);

    // Exact hash
    if (name_len == 40) {
        bool valid_hash = true;
        for (int i = 0; i < 40; i++) {
            if (!isxdigit(name[i])) valid_hash = false;
        }

        if (valid_hash) {
            strncpy(out, name, 40);
            out[40] = '\0';
            return true;
        }
    }

    // Reject absolute paths and ".." so names can't escape the database directory
    if (name[0] == '\0' || name[0] == '/' || strstr(name, "..") != NULL) return false;

    char ref_path[DATABASE_PATH_LENGTH]; // This should be big enough

    // .myvcs/<name> case
    myvcs_database_path(ref_path, "%s", name);
    if (file_exists(ref_path)) {
        return myvcs_follow_ref(ref_path, out, 0, NULL);
    }

    // .myvcs/refs/tags/<name>
    myvcs_database_path(ref_path, "refs/tags/%s", name);
    if (file_exists(ref_path)) {
        return myvcs_follow_ref(ref_path, out, 0, NULL);
    }

    // .myvcs/refs/heads/<name>
    myvcs_database_path(ref_path, "refs/heads/%s", name);
    if (file_exists(ref_path)) {
        return myvcs_follow_ref(ref_path, out, 0, NULL);
    }

    // .myvcs/refs/remotes/<name>
    myvcs_database_path(ref_path, "refs/remotes/%s", name);
    if (file_exists(ref_path)) {
        return myvcs_follow_ref(ref_path, out, 0, NULL);
    }

    // .myvcs/refs/remotes/<name>/HEAD
    myvcs_database_path(ref_path, "refs/remotes/%s/HEAD", name);
    if (file_exists(ref_path)) {
        return myvcs_follow_ref(ref_path, out, 0, NULL);
    }

    if (name_len >= 4 && isxdigit(name[0]) && isxdigit(name[1])) {
        myvcs_database_path(ref_path, "objects/%c%c", name[0], name[1]);

        DIR* dir = opendir(ref_path);
        if (dir == NULL) return false;

        const char* prefix = name+2;
        size_t prefix_len = name_len-2;

        int matched = 0;
        char matched_name[38];
        struct dirent* entry;

        while ((entry = readdir(dir)) != NULL) {
            if (strlen(entry->d_name) == 38) {
                if (memcmp(entry->d_name, prefix, prefix_len) == 0) {
                    if (!matched) {
                        memcpy(matched_name, entry->d_name, 38);
                        matched = true;
                    } else {
                        fprintf(stderr, "fatal: short object ID is ambiguous\n");
                        exit(FAILURE_EXIT_CODE);
                    }
                }
            }
        }

        if (matched) {
            closedir(dir);
            out[0] = name[0];
            out[1] = name[1];
            memcpy(out+2, matched_name, 38);
            out[40] = '\0';
            return true;
        }

        closedir(dir);
    }

    return false;
}

// final_ref (optional, caller initialises *final_ref to NULL and frees it):
bool myvcs_follow_ref(const char* ref_path, char out[41], int depth, char** final_ref) {
    if (depth > 5) {
        fprintf(stderr, "fatal: symbolic ref loop\n");
        exit(FAILURE_EXIT_CODE);
    }

    if (final_ref != NULL) {
        free(*final_ref);
        *final_ref = strdup(ref_path);
        if (*final_ref == NULL) {
            fprintf(stderr, "error: out of memory\n");
            exit(FAILURE_EXIT_CODE);
        }
    }

    if (!file_exists(ref_path) || folder_exists(ref_path)) {
        return false;
    }

    Buffer ref_file = buffer_from_file(ref_path);
    if (ref_file.size == 41) {
        bool valid_hash = true;
        for (int i = 0; i < 40; i++) {
            if (!isxdigit(((char*)ref_file.data)[i])) valid_hash = false;
        }

        if (valid_hash) {
            memcpy(out, ref_file.data, 40);
            out[40] = '\0';
            free(ref_file.data);
            return true;
        }
    }

    if (ref_file.size > 5 && memcmp(ref_file.data, "ref: ", 5) == 0) {
        const char* target = (const char*)ref_file.data + 5;
        int target_len = (int)(ref_file.size - 5);
        if (target_len > 0 && target[target_len - 1] == '\n') target_len--; // trailing newline is optional

        int n = snprintf(NULL, 0, "%s/%.*s", myvcs_database_directory(), target_len, target);
        char* next_ref = malloc(n + 1);
        if (next_ref == NULL) {
            fprintf(stderr, "error: out of memory\n");
            exit(FAILURE_EXIT_CODE);
        }
        snprintf(next_ref, n + 1, "%s/%.*s", myvcs_database_directory(), target_len, target);
        free(ref_file.data);

        // Reject absolute paths and ".." in the target (only the part after the database directory)
        const char* target_name = next_ref + strlen(myvcs_database_directory()) + 1;
        if (target_name[0] == '\0' || target_name[0] == '/' || strstr(target_name, "..") != NULL) {
            free(next_ref);
            return false;
        }

        bool ok = myvcs_follow_ref(next_ref, out, depth + 1, final_ref);
        free(next_ref);
        return ok;
    }

    free(ref_file.data); // neither a hash nor a "ref:" line
    return false;
}

bool myvcs_commit_parse(Object object, CommitInfo* info) {
	memset(info, 0, sizeof(*info));
	if (strcmp(object.type, "commit") != 0) return false;

	const char* cursor = (const char*)object.data;
	size_t remaining = object.size;
	bool has_tree = false, has_author = false, has_committer = false;

	while (remaining > 0) {
		Token line = chop_by_delim(&cursor, &remaining, '\n');
		if (line.length == 0) break; // end of headers
		if (line.data[0] == ' ') continue; // multi-line header continuation

		const char* space = memchr(line.data, ' ', line.length);
		if (space == NULL) goto corrupt;

		const size_t key_length = space - line.data;
		const char* value = space + 1;
		const size_t value_length = line.length - key_length - 1;

		if (key_length == 4 && memcmp(line.data, "tree", 4) == 0) {
			if (has_tree || !hex_hash_valid(value, value_length)) goto corrupt;
			memcpy(info->tree, value, 40);
			info->tree[40] = '\0';
			has_tree = true;
		} else if (key_length == 6 && memcmp(line.data, "parent", 6) == 0) {
			if (!hex_hash_valid(value, value_length)) goto corrupt;
			Hex parent;
			memcpy(parent.hex, value, 40);
			parent.hex[40] = '\0';
			array_append(&info->parents, parent);
		} else if (key_length == 6 && memcmp(line.data, "author", 6) == 0) {
			if (has_author || !commit_parse_signature(value, value_length, &info->author)) goto corrupt;
			has_author = true;
		} else if (key_length == 9 && memcmp(line.data, "committer", 9) == 0) {
			if (has_committer || !commit_parse_signature(value, value_length, &info->committer)) goto corrupt;
			has_committer = true;
		}
	}

	if (!has_tree || !has_author || !has_committer) goto corrupt;

	info->message = cursor;
	info->message_length = remaining;
	return true;

corrupt:
	myvcs_commit_info_free(info);
	return false;
}

void myvcs_commit_info_free(CommitInfo* info) {
	array_free(&info->parents);
	array_reset(&info->parents);
}

// Writes a commit object and stores its hash in out
void myvcs_commit_object_create(const char tree_hex[41], HexList parents, const char* message, char out[41]) {
	const char* author_name = myvcs_author_name();
	const char* author_email = myvcs_author_email();

	if (author_name == NULL || author_email == NULL) {
		fprintf(stderr, "error: env MYVCS_AUTHOR_NAME and MYVCS_AUTHOR_EMAIL are required for commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	const char* committer_name = myvcs_committer_name();
	if (committer_name == NULL) committer_name = author_name;
	const char* committer_email = myvcs_committer_email();
	if (committer_email == NULL) committer_email = author_email;

	time_t now = time(NULL);
	char tz[6];
	strftime(tz, sizeof(tz), "%z", localtime(&now));

	// Memory stream, because the number of parent lines varies
	char* content = NULL;
	size_t content_size = 0;
	FILE* f = open_memstream(&content, &content_size);
	if (f == NULL) {
		fprintf(stderr, "error: could not allocate memory for commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	fprintf(f, "tree %s\n", tree_hex);
	for (size_t i = 0; i < parents.length; i++) {
		fprintf(f, "parent %s\n", parents.data[i].hex);
	}
	fprintf(f, "author %s <%s> %lld %s\n", author_name, author_email, (long long)now, tz);
	fprintf(f, "committer %s <%s> %lld %s\n", committer_name, committer_email, (long long)now, tz);
	fprintf(f, "\n%s\n", message);

	if (fclose(f) != 0) {
		fprintf(stderr, "error: could not allocate memory for commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	const size_t header_size = snprintf(NULL, 0, "commit %zu", content_size) + 1;
	const size_t object_size = header_size + content_size;
	uint8_t* object_data = malloc(object_size);
	if (object_data == NULL) {
		fprintf(stderr, "error: could not allocate memory for commit\n");
		exit(FAILURE_EXIT_CODE);
	}

	snprintf((char*)object_data, header_size, "commit %zu", content_size);
	memcpy(object_data + header_size, content, content_size);
	free(content);

	uint8_t hash[20];
	sha1(object_size, object_data, hash);
	hash_to_string(hash, out);

	myvcs_object_write(out, (Object) {
		"commit", object_size, object_data, object_data
	});
	free(object_data);
}

// ref_path is the full path, including the database directory
void myvcs_ref_write(const char* ref_path, const char hex[41]) {
	char path[DATABASE_PATH_LENGTH];
	if (snprintf(path, sizeof(path), "%s", ref_path) >= (int)sizeof(path)) {
		fprintf(stderr, "error: path too long '%s'\n", ref_path);
		exit(FAILURE_EXIT_CODE);
	}

	// Create parent folders for names with slashes
	for (char* p = path + strlen(myvcs_database_directory()) + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(path, 0777); // EEXIST is fine
			*p = '/';
		}
	}

	FILE* f = fopen(path, "wb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open '%s' for writing\n", path);
		exit(FAILURE_EXIT_CODE);
	}
	fprintf(f, "%s\n", hex);
	fclose(f);
}

// Deletes the ref and the parent folders that become empty
void myvcs_ref_delete(const char* ref_path) {
	if (unlink(ref_path) != 0) {
		fprintf(stderr, "error: could not delete '%s'\n", ref_path);
		exit(FAILURE_EXIT_CODE);
	}

	char* path = strdup(ref_path);
	assert(path != NULL);

	// refs/heads and refs/tags themselves are kept
	const char* kind = strchr(path + strlen(myvcs_database_directory()) + 1, '/') + 1;
	const char* name = strchr(kind, '/') + 1;

	char* slash;
	while ((slash = strrchr(path, '/')) != NULL && slash >= name) {
		*slash = '\0';
		if (rmdir(path) != 0) break; // not empty
	}

	free(path);
}

// Validates the name of a new branch and writes the path of its ref to ref_path
void myvcs_branch_new_path(const char* name, char ref_path[DATABASE_PATH_LENGTH]) {
	if (!myvcs_branch_name_valid(name)) {
		fprintf(stderr, "fatal: '%s' is not a valid branch name\n", name);
		exit(FAILURE_EXIT_CODE);
	}

	myvcs_database_path(ref_path, "refs/heads/%s", name);

	if (file_exists(ref_path) || folder_exists(ref_path)) {
		fprintf(stderr, "fatal: a branch named '%s' already exists\n", name);
		exit(FAILURE_EXIT_CODE);
	}
}

// Name of the branch from the path of its ref, NULL if it is not a branch
const char* myvcs_branch_name_from_path(const char* ref_path) {
	if (ref_path == NULL) return NULL;

	char prefix[DATABASE_PATH_LENGTH];
	myvcs_database_path(prefix, "refs/heads/");
	const size_t length = strlen(prefix);
	return strncmp(ref_path, prefix, length) == 0 ? ref_path + length : NULL;
}

// value is a commit hash or "ref: " and the path of a ref
void myvcs_head_write(const char* value) {
	char head_path[DATABASE_PATH_LENGTH];
	char lock_path[DATABASE_PATH_LENGTH];
	myvcs_database_path(head_path, "HEAD");
	myvcs_database_path(lock_path, "HEAD.lock");

	FILE* f = fopen(lock_path, "wb");
	if (f == NULL) {
		fprintf(stderr, "error: could not open '%s' for writing\n", lock_path);
		exit(FAILURE_EXIT_CODE);
	}

	const bool written = fprintf(f, "%s\n", value) > 0;
	if (fclose(f) != 0 || !written || rename(lock_path, head_path) != 0) {
		fprintf(stderr, "error: could not update HEAD\n");
		exit(FAILURE_EXIT_CODE);
	}
}

// Points HEAD to a branch
void myvcs_head_write_branch(const char* name) {
	char value[DATABASE_PATH_LENGTH];
	snprintf(value, sizeof(value), "ref: refs/heads/%s", name);
	myvcs_head_write(value);
}

// True if ancestor can be reached from hex by following parents, a commit is its own ancestor
bool myvcs_commit_is_ancestor(const char ancestor[41], const char hex[41]) {
	HexList visited = {0}; // also the queue, commits after current are not checked yet
	Hex start;
	memcpy(start.hex, hex, 41);
	array_append(&visited, start);

	bool found = false;
	for (size_t current = 0; current < visited.length && !found; current++) {
		if (strcmp(visited.data[current].hex, ancestor) == 0) {
			found = true;
			break;
		}

		Object object = myvcs_object_load(visited.data[current].hex);
		CommitInfo commit;
		if (!myvcs_commit_parse(object, &commit)) {
			fprintf(stderr, "error: incomplete / corrupted commit %s\n", visited.data[current].hex);
			exit(FAILURE_EXIT_CODE);
		}

		for (size_t i = 0; i < commit.parents.length; i++) {
			const Hex parent = commit.parents.data[i];
			bool seen = false;
			for (size_t j = visited.length; j > 0 && !seen; j--) {
				seen = strcmp(visited.data[j-1].hex, parent.hex) == 0;
			}
			if (!seen) array_append(&visited, parent);
		}

		myvcs_commit_info_free(&commit);
		free(object.base);
	}

	array_free(&visited);
	return found;
}

bool myvcs_object_exists(const char hex[41]) {
	char path[DATABASE_PATH_LENGTH];
	myvcs_database_path(path, "objects/%c%c/%s", hex[0], hex[1], hex+2);
	return file_exists(path);
}

void myvcs_object_expect_type(const char hex[41], const char* type) {
	Object object = myvcs_object_load(hex);
	if (strcmp(object.type, type) != 0) {
		fprintf(stderr, "error: object %s is a %s, not a %s\n", hex, object.type, type);
		exit(FAILURE_EXIT_CODE);
	}
	free(object.base);
}

// "<name> <<email>> <timestamp> <tz>"
bool commit_parse_signature(const char* line, size_t length, CommitSignature* sig) {
	const char* end = line + length;

	const char* lt = memchr(line, '<', length);
	if (lt == NULL) return false;
	const char* gt = memchr(lt, '>', end - lt);
	if (gt == NULL) return false;

	size_t name_length = lt - line;
	while (name_length > 0 && line[name_length - 1] == ' ') name_length--;

	sig->name = line;
	sig->name_length = name_length;
	sig->email = lt + 1;
	sig->email_length = gt - lt - 1;

	const char* p = gt + 1;
	if (p >= end || *p != ' ') return false;
	p++;

	if (p >= end || !isdigit((unsigned char)*p)) return false;
	long long timestamp = 0;
	while (p < end && isdigit((unsigned char)*p)) {
		timestamp = timestamp * 10 + (*p - '0');
		p++;
	}
	sig->timestamp = (time_t)timestamp;

	if (end - p != 6 || p[0] != ' ') return false;
	const char* tz = p + 1;
	if (tz[0] != '+' && tz[0] != '-') return false;
	for (int i = 1; i < 5; i++) {
		if (!isdigit((unsigned char)tz[i])) return false;
	}

	const int hh = (tz[1] - '0') * 10 + (tz[2] - '0');
	const int mm = (tz[3] - '0') * 10 + (tz[4] - '0');
	sig->tz_offset = (long)hh * 3600 + (long)mm * 60;
	if (tz[0] == '-') sig->tz_offset = -sig->tz_offset;

	memcpy(sig->tz, tz, 5);
	sig->tz[5] = '\0';
	return true;
}

bool hex_hash_valid(const char* s, size_t length) {
	if (length != 40) return false;
	for (size_t i = 0; i < 40; i++) {
		if (!isxdigit((unsigned char)s[i])) return false;
	}
	return true;
}


bool myvcs_branch_name_valid(const char* name) {
	const size_t len = strlen(name);
	if (len == 0 || len > 255) return false;

	if (name[0] == '-' || name[0] == '/' || name[0] == '.' || name[len - 1] == '/' || name[len - 1] == '.') return false;
	if (strstr(name, "..") != NULL || strstr(name, "//") != NULL || strstr(name, "@{") != NULL) return false;
	if (len >= 5 && strcmp(name + len - 5, ".lock") == 0) return false;

	for (size_t i = 0; i < len; i++) {
		const unsigned char c = (unsigned char)name[i];
		if (c < 0x20 || c == 0x7F) return false;
		if (c == ' ' || c == '~' || c == '^' || c == ':' || c == '?' || c == '*' || c == '[' || c == '\\') return false;
	}

	return true;
}

// Walks refs/heads recursively and appends every branch name
void myvcs_branch_collect(const char* dir, const char* prefix, StringList* names) {
	DIR* d = opendir(dir);
	if (d == NULL) return;

	struct dirent* entry;
	while ((entry = readdir(d)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;

		char path[1024];
		char name[1024];
		snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
		snprintf(name, sizeof(name), "%s%s", prefix, entry->d_name);

		if (folder_exists(path)) {
			char sub_prefix[1024];
			snprintf(sub_prefix, sizeof(sub_prefix), "%s/", name);
			myvcs_branch_collect(path, sub_prefix, names);
		} else {
			array_append(names, strdup(name));
		}
	}

	closedir(d);
}

int myvcs_branch_name_compare(const void* a, const void* b) {
	return strcmp(*(char* const*)a, *(char* const*)b);
}

// Writes an annotated tag object and stores its hash in out
void myvcs_tag_object_create(const char target_hex[41], const char* name, const char* message, char out[41]) {
	const char* tagger_name = myvcs_committer_name();
	if (tagger_name == NULL) tagger_name = myvcs_author_name();
	const char* tagger_email = myvcs_committer_email();
	if (tagger_email == NULL) tagger_email = myvcs_author_email();

	if (tagger_name == NULL || tagger_email == NULL) {
		fprintf(stderr, "error: env MYVCS_AUTHOR_NAME and MYVCS_AUTHOR_EMAIL are required for annotated tags\n");
		exit(FAILURE_EXIT_CODE);
	}

	time_t now = time(NULL);
	char tz[6];
	strftime(tz, sizeof(tz), "%z", localtime(&now));

	Object target = myvcs_object_load(target_hex);

	const char* format = "object %s\ntype %s\ntag %s\ntagger %s <%s> %lld %s\n\n%s\n";
	size_t content_size = snprintf(NULL, 0, format, target_hex, target.type, name,
	                               tagger_name, tagger_email, (long long)now, tz, message);
	size_t header_size = snprintf(NULL, 0, "tag %zu", content_size) + 1;

	size_t object_size = header_size + content_size;
	char* object_data = malloc(object_size + 1);
	if (object_data == NULL) {
		fprintf(stderr, "error: could not allocate memory for tag\n");
		exit(FAILURE_EXIT_CODE);
	}

	snprintf(object_data, header_size, "tag %zu", content_size);
	snprintf(object_data + header_size, content_size + 1, format, target_hex, target.type, name,
	         tagger_name, tagger_email, (long long)now, tz, message);

	uint8_t hash[20];
	sha1(object_size, (uint8_t*)object_data, hash);
	hash_to_string(hash, out);

	myvcs_object_write(out, (Object) {
		"tag", object_size, (uint8_t*)object_data, object_data
	});

	free(object_data);
	free(target.base);
}

// Follows annotated tags until hex is the hash of something that isn't a tag
void myvcs_peel_tag(char hex[41]) {
	while (true) {
		Object object = myvcs_object_load(hex);
		if (strcmp(object.type, "tag") != 0) {
			free(object.base);
			return;
		}

		// First line is always "object <hash>\n"
		const char* data = (const char*)object.data;
		if (object.size < 48 || memcmp(data, "object ", 7) != 0 || !hex_hash_valid(data + 7, 40) || data[47] != '\n') {
			fprintf(stderr, "error: corrupted tag %s\n", hex);
			exit(FAILURE_EXIT_CODE);
		}

		memcpy(hex, data + 7, 40);
		free(object.base);
	}
}

// Generic helpers

Buffer zlib_compress(size_t size, const void* data) {
	size_t compressed_size = compressBound(size);
	uint8_t* compressed_data = malloc(compressed_size);
	if (compressed_data == NULL) {
		fprintf(stderr, "error: could not allocate buffer\n");
		exit(FAILURE_EXIT_CODE);
	}

	if (compress(compressed_data, &compressed_size, data, size) != Z_OK) {
		fprintf(stderr, "error: compression failed\n");
		exit(FAILURE_EXIT_CODE);
	}

	return (Buffer) {
		compressed_size, compressed_data
	};
}

Buffer zlib_uncompress(size_t size, const void* data) {
	size_t capacity = size * 4 + 64; // Initial guess

	uint8_t* decompressed_data = malloc(capacity);
	if (decompressed_data == NULL) {
		fprintf(stderr, "error: could not allocate buffer\n");
		exit(FAILURE_EXIT_CODE);
	}

	while (true) {
		size_t decompressed_size = capacity;
		int rc = uncompress(decompressed_data, &decompressed_size, data, size);

		if (rc == Z_OK) {
			return (Buffer) {
				decompressed_size, decompressed_data
			};
		}

		// corrupt data or out of memory
		if (rc != Z_BUF_ERROR) {
			fprintf(stderr, "error: decompression failed\n");
			exit(FAILURE_EXIT_CODE);
		}

		// too small: grow and retry
		capacity *= 2;
		uint8_t* buf = realloc(decompressed_data, capacity);
		assert(buf != NULL);
		decompressed_data = buf;
	}
}
