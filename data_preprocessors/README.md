This component is responsible for cleaning, transforming, and preparing the raw data for machine learning model training.

## Scripts

*   `preprocessor.py`: A Python script that includes functions for:
    *   **Data Cleaning:** Handling missing values (e.g., using imputation).
    *   **Data Transformation:** Applying scaling to numerical features (e.g., StandardScaler) and encoding to categorical features (e.g., OneHotEncoder).
    *   **Feature Engineering:** Creating new, potentially more informative features from the existing data.
    *   It leverages `scikit-learn` pipelines for creating a reproducible preprocessing workflow.

## Preprocessing Steps (General Outline)

1.  **Load Raw/Cleaned Data:** Input data from the `data_collectors` stage.
2.  **Feature Engineering:**
    *   Create domain-specific features (e.g., time-based aggregations, ratio features, service identification from port numbers).
    *   For network data: Extract features from packet headers, flow statistics (e.g., packet rate, byte rate).
    *   For host logs: Parse log messages, extract entities, count event occurrences.
3.  **Handle Missing Data:** Impute missing values using strategies like mean, median, mode, or a constant.
4.  **Encode Categorical Features:** Convert categorical strings to numerical representations (e.g., one-hot encoding, label encoding).
5.  **Scale Numerical Features:** Normalize or standardize numerical features to a common scale (e.g., MinMaxScaler, StandardScaler). This is important for many ML algorithms.
6.  **Output Processed Data:** Save the transformed feature set for use by the `ml_model_training` component.
