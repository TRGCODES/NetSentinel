"""
model.py - Builds the machine-learning pipeline and saves / loads it.

Pipeline = Preprocessing  ->  Random Forest
    * protocol_type, service, flag are text  -> One-Hot Encoding (text -> 0/1 columns)
    * the other 38 columns are already numbers -> passed through unchanged
      (Random Forest does not need scaling, so we keep the numbers as they are)

Putting the encoder INSIDE the pipeline guarantees that the exact same
preprocessing used during training is applied during prediction.
"""
import joblib
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from config import CATEGORICAL_FEATURES, MODEL_FILE, NUMERIC_FEATURES, RANDOM_STATE


def make_preprocessor() -> ColumnTransformer:
    return ColumnTransformer(
        transformers=[
            # handle_unknown="ignore": a service never seen in training becomes all-zeros
            ("text_to_numbers", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_FEATURES),
            ("numbers", "passthrough", NUMERIC_FEATURES),
        ]
    )


def make_random_forest() -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=100,      # 100 decision trees vote together
        min_samples_leaf=2,    # avoids memorising single odd records, keeps file small
        n_jobs=-1,             # use all CPU cores
        random_state=RANDOM_STATE,
    )


def make_pipeline(classifier=None) -> Pipeline:
    return Pipeline(
        steps=[
            ("preprocess", make_preprocessor()),
            ("classifier", classifier if classifier is not None else make_random_forest()),
        ]
    )


def save_bundle(bundle: dict, path=MODEL_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path, compress=3)


def load_bundle(path=MODEL_FILE) -> dict:
    """
    Load the saved model. If the file is missing, or was saved with a
    different scikit-learn version and cannot be read, retrain automatically.
    """
    try:
        return joblib.load(path)
    except Exception as err:  # noqa: BLE001 - any load problem -> retrain
        print(f"[model] Could not load saved model ({type(err).__name__}). Retraining now...")
        from train import train_and_save

        return train_and_save(verbose=False)
