import os
from git import Repo
from datetime import datetime

BASE_DIR = "temp_repos"


def clone_repo(repo_url: str, repo_name: str):
    """
    Clones a GitHub repository into local storage
    """

    if not os.path.exists(BASE_DIR):
        os.makedirs(BASE_DIR)

    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    local_path = os.path.join(BASE_DIR, f"{repo_name.replace('/', '_')}_{timestamp}")

    try:
        Repo.clone_from(repo_url, local_path)

        return {
            "status": "success",
            "local_path": local_path,
            "repo": repo_name
        }

    except Exception as e:
        return {
            "status": "failed",
            "error": str(e),
            "repo": repo_name
        }